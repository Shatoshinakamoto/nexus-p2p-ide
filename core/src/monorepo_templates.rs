//! monorepo_templates -- `MONO-TEMPLATE-03` dry-run context-saving monorepo scaffold planner.
//!
//! Pure, deterministic, zero-network, zero-filesystem-write planner (`CCR-1`, `CCR-5`) grounded in
//! `templates/monorepo/templates-v1.json` and `templates/monorepo/README.md`:
//!   * Visual picker catalog ([`monorepo_template_catalog`]) listing all 5 variants (`python`, `typescript`, `go`,
//!     `rust`, `bloodv2`) with `CCR-3` pickers-before-text-boxes ordering, `CCR-2` settings parity keys, and an honest
//!     `BloodV2` v0.2 host-CLI pairing note.
//!   * Strict allow-list validators matching the `templates/monorepo/` security contract:
//!     - Repo IDs & slugs: `^[a-z0-9][a-z0-9_-]{0,63}$` (bounded `<= 64` bytes; no duplicates).
//!     - `prefix`: clean relative POSIX segments only (`CWE-22`: rejects `..`, `.`, leading/trailing `/`, `\`, `:`,
//!       null bytes, control chars, whitespace, and empty/duplicate segments).
//!     - `url`: `https://` and `ssh://` only (rejects `file://`, `http://`, `git://`, userinfo injection on HTTPS and
//!       non-`git` or passworded userinfo on SSH, whitespace, control chars, backslashes, and missing/invalid hosts).
//!     - `default_branch` & `allowed_push_branch`: rejects leading `-`, whitespace, `..`, `//`, `@{`, `.lock`,
//!       trailing `/`/`.`, control chars, and git-ref-invalid characters (`CWE-88`).
//!     - Fail-closed write policy: `push_allowed` defaults to `false`; rejects `push_allowed: true` when `role` is
//!       `read-only`, `upstream` / `third-party-upstream`, or `archived`.
//!   * Dry-run [`plan_monorepo_scaffold`] returning ordered [`ScaffoldFilePlan`] entries (`AGENTS.md`, `llms.txt`,
//!     `.gitignore`, `manifests/repositories.json`, selected variant control-plane files, optional BloodV2 addon,
//!     `UNITY-PERSPECTIVE-PROMPT.md`) with bounded byte estimates and onboarding token budgets (`< 800` tok `llms.txt`,
//!     `< 1,500` tok Unity prompt).
//!
//! Trust boundary & serialization:
//!   * Output view-model/descriptor structs are `Serialize`-only; only request/input types implement `Deserialize`.
//!   * Zero regex crates, zero `unsafe`, zero shell/process calls, zero disk writes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Schema version matching `templates/monorepo/templates-v1.json`.
pub const TEMPLATE_SCHEMA_VERSION: u32 = 1;
/// Template family identifier matching `templates/monorepo/templates-v1.json`.
pub const TEMPLATE_FAMILY: &str = "nexus-context-saving-monorepo";
/// Maximum allowed length for a repository ID or slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub const MAX_REPO_ID_LEN: usize = 64;
/// Maximum allowed length for a manifest `prefix`.
pub const MAX_PREFIX_LEN: usize = 256;
/// Maximum allowed length for a repository `url`.
pub const MAX_URL_LEN: usize = 512;
/// Maximum allowed length for a git branch name.
pub const MAX_BRANCH_LEN: usize = 128;
/// Maximum allowed length for a license identifier or capability tag.
pub const MAX_METADATA_STR_LEN: usize = 64;
/// Maximum repositories per scaffold plan (matches `bloodv2/manifest_guard.bv2` cap of `512`).
pub const MAX_REPOSITORIES: usize = 512;
/// Maximum capabilities/depends_on entries per repository.
pub const MAX_TAGS_PER_REPO: usize = 32;
/// Minimum/maximum shallow clone depth (matches `templates-v1.json` `settings_parity.shallow_depth`).
pub const MIN_SHALLOW_DEPTH: u32 = 1;
pub const MAX_SHALLOW_DEPTH: u32 = 1_000;
/// Onboarding token budget for `llms.txt` (`< 800` tokens).
pub const LLMS_TXT_MAX_TOKENS: u64 = 800;
/// Onboarding token budget for `UNITY-PERSPECTIVE-PROMPT.md` (`< 1,500` tokens).
pub const UNITY_PROMPT_MAX_TOKENS: u64 = 1_500;

/// Base template file sizes in bytes copied from `a:\AntiGravity\Nexus-Mono-Repo\templates\monorepo\`.
const BASE_AGENTS_MD_BYTES: u64 = 1_372;
const BASE_LLMS_TXT_BYTES: u64 = 1_780;
const BASE_GITIGNORE_BYTES: u64 = 518;
const BASE_UNITY_PROMPT_BYTES: u64 = 4_676;

const BASE_PYTHON_REPO_CTL_BYTES: u64 = 14_509;
const BASE_TS_REPO_CTL_BYTES: u64 = 9_206;
const BASE_GO_MOD_BYTES: u64 = 41;
const BASE_GO_MAIN_BYTES: u64 = 9_401;
const BASE_RUST_CARGO_TOML_BYTES: u64 = 171;
const BASE_RUST_MAIN_RS_BYTES: u64 = 20_010;
const BASE_BV2_GUARD_BYTES: u64 = 1_667;
const BASE_BV2_README_BYTES: u64 = 1_789;

/// Honest scope/pairing note for `BloodV2` v0.2 addon variant.
pub const BLOODV2_PAIRING_NOTE: &str = "Pure BV2-IR v0.2 guards (needs []) only; BloodV2 v0.2 does not yet provide stdlib JSON, filesystem, or subprocess IO, so pair it with a host CLI (python, typescript, go, or rust).";

/// Monorepo template variant selectable in the UI picker (`CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MonorepoTemplateVariant {
    Python,
    #[serde(alias = "ts")]
    TypeScript,
    Go,
    Rust,
    #[serde(alias = "bv2")]
    BloodV2,
}

impl MonorepoTemplateVariant {
    /// Ordered picker variants matching `templates/monorepo/templates-v1.json`.
    #[must_use]
    pub const fn all() -> [Self; 5] {
        [Self::Python, Self::TypeScript, Self::Go, Self::Rust, Self::BloodV2]
    }

    /// Canonical string ID matching `templates-v1.json`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::BloodV2 => "bloodv2",
        }
    }

    /// Whether this variant is a standalone host CLI (`false` for `bloodv2` invariant addon).
    #[must_use]
    pub const fn is_host_cli(self) -> bool {
        !matches!(self, Self::BloodV2)
    }

    /// Human-readable picker descriptor matching `templates-v1.json`.
    #[must_use]
    pub fn descriptor(self) -> MonorepoTemplateVariantDescriptor {
        match self {
            Self::Python => MonorepoTemplateVariantDescriptor {
                id: "python",
                label: "Python (stdlib, full fetch/drop/unity CLI)",
                recommended: true,
                role: "host-cli",
                pair_with: vec![],
                runtime_min: "Python 3.11+",
                external_deps: 0,
                commands: vec!["validate-manifest", "status", "plan-unity", "fetch", "drop"],
                files: vec![TemplateFileSpec {
                    src: "python/repo_ctl.py",
                    dest: "tools/workspace/repo_ctl.py",
                    base_bytes: BASE_PYTHON_REPO_CTL_BYTES,
                }],
                check_cmd: vec!["python", "-m", "py_compile", "tools/workspace/repo_ctl.py"],
                notes: "Closest mirror of Nexus-Mono-Repo tools/workspace/repo.py; handles Windows read-only git pack cleanup.",
            },
            Self::TypeScript => MonorepoTemplateVariantDescriptor {
                id: "typescript",
                label: "TypeScript / Node ESM (zero-dep, no npm install)",
                recommended: false,
                role: "host-cli",
                pair_with: vec![],
                runtime_min: "Node 22/24+",
                external_deps: 0,
                commands: vec!["validate-manifest", "status", "plan-unity"],
                files: vec![TemplateFileSpec {
                    src: "typescript/repo-ctl.mjs",
                    dest: "tools/workspace/repo-ctl.mjs",
                    base_bytes: BASE_TS_REPO_CTL_BYTES,
                }],
                check_cmd: vec!["node", "--check", "tools/workspace/repo-ctl.mjs"],
                notes: "Zero package.json bloat; ideal for JS/TS and IDE-centric teams.",
            },
            Self::Go => MonorepoTemplateVariantDescriptor {
                id: "go",
                label: "Go (single static binary, stdlib only)",
                recommended: false,
                role: "host-cli",
                pair_with: vec![],
                runtime_min: "Go 1.22+",
                external_deps: 0,
                commands: vec!["validate-manifest", "status", "plan-unity"],
                files: vec![
                    TemplateFileSpec {
                        src: "go/go.mod",
                        dest: "tools/workspace/go.mod",
                        base_bytes: BASE_GO_MOD_BYTES,
                    },
                    TemplateFileSpec {
                        src: "go/main.go",
                        dest: "tools/workspace/main.go",
                        base_bytes: BASE_GO_MAIN_BYTES,
                    },
                ],
                check_cmd: vec!["go", "vet", "./..."],
                notes: "Fast startup and cross-compilation; strong net/url and os/exec safety.",
            },
            Self::Rust => MonorepoTemplateVariantDescriptor {
                id: "rust",
                label: "Rust (zero-crate stdlib, forbid unsafe)",
                recommended: false,
                role: "host-cli",
                pair_with: vec![],
                runtime_min: "Rust 1.75+",
                external_deps: 0,
                commands: vec!["validate-manifest", "status", "plan-unity"],
                files: vec![
                    TemplateFileSpec {
                        src: "rust/Cargo.toml",
                        dest: "tools/workspace/Cargo.toml",
                        base_bytes: BASE_RUST_CARGO_TOML_BYTES,
                    },
                    TemplateFileSpec {
                        src: "rust/src/main.rs",
                        dest: "tools/workspace/src/main.rs",
                        base_bytes: BASE_RUST_MAIN_RS_BYTES,
                    },
                ],
                check_cmd: vec!["rustc", "--edition", "2021", "-D", "warnings", "tools/workspace/src/main.rs"],
                notes: "Compiles offline with zero crates; embeddable directly inside Rust desktop apps.",
            },
            Self::BloodV2 => MonorepoTemplateVariantDescriptor {
                id: "bloodv2",
                label: "BloodV2 .bv2 (pure effect-bounded invariants addon)",
                recommended: false,
                role: "invariant-spec",
                pair_with: vec!["python", "typescript", "go", "rust"],
                runtime_min: "BloodV2 tools/bv2emit (Python 3.11+)",
                external_deps: 0,
                commands: vec!["parse-ir", "emit-targets"],
                files: vec![
                    TemplateFileSpec {
                        src: "bloodv2/manifest_guard.bv2",
                        dest: "contracts/manifest_guard.bv2",
                        base_bytes: BASE_BV2_GUARD_BYTES,
                    },
                    TemplateFileSpec {
                        src: "bloodv2/README.md",
                        dest: "contracts/README.md",
                        base_bytes: BASE_BV2_README_BYTES,
                    },
                ],
                check_cmd: vec!["python", "tools/bv2emit/bv2parse.py", "contracts/manifest_guard.bv2"],
                notes: BLOODV2_PAIRING_NOTE,
            },
        }
    }
}

/// Checkout strategy selectable in Settings (`CCR-2`, `CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckoutStrategy {
    #[default]
    OnDemandCache,
    GitSubtree,
}

impl CheckoutStrategy {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::OnDemandCache => "on-demand-cache",
            Self::GitSubtree => "git-subtree",
        }
    }
}

/// Repository access role in `manifests/repositories.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepoRole {
    FirstParty,
    ReadOnly,
    #[serde(alias = "third-party-upstream")]
    Upstream,
    Archived,
}

impl RepoRole {
    /// Canonical `kind` string written into `manifests/repositories.json`.
    #[must_use]
    pub const fn manifest_kind(self) -> &'static str {
        match self {
            Self::FirstParty => "first-party",
            Self::ReadOnly => "read-only",
            Self::Upstream => "third-party-upstream",
            Self::Archived => "archived",
        }
    }

    /// Read-only / upstream / archived roles MUST fail closed (`push_allowed: false`).
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Upstream | Self::Archived)
    }
}

/// Template source-to-destination mapping descriptor (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplateFileSpec {
    pub src: &'static str,
    pub dest: &'static str,
    pub base_bytes: u64,
}

/// Picker descriptor for one template variant (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoTemplateVariantDescriptor {
    pub id: &'static str,
    pub label: &'static str,
    pub recommended: bool,
    pub role: &'static str,
    pub pair_with: Vec<&'static str>,
    pub runtime_min: &'static str,
    pub external_deps: u32,
    pub commands: Vec<&'static str>,
    pub files: Vec<TemplateFileSpec>,
    pub check_cmd: Vec<&'static str>,
    pub notes: &'static str,
}

/// Placeholder input field schema matching `templates-v1.json` (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplatePlaceholderSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub default: &'static str,
    pub kind: &'static str,
}

/// Default settings parity contract matching `templates-v1.json` (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoDefaults {
    pub checkout_strategy: &'static str,
    pub push_allowed_default: bool,
    pub shallow_depth: u32,
    pub idle_background_polling: bool,
    pub enable_bloodv2_guards: bool,
}

/// Settings key mapping matching `templates-v1.json` (`CCR-2`, `Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoSettingsParity {
    pub checkout_strategy_key: &'static str,
    pub checkout_strategy_options: [&'static str; 2],
    pub default_push_allowed_key: &'static str,
    pub shallow_depth_key: &'static str,
    pub shallow_depth_min: u32,
    pub shallow_depth_max: u32,
    pub enable_bloodv2_guards_key: &'static str,
}

/// Full picker catalog for Settings / New Monorepo wizard (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoTemplateCatalog {
    pub schema_version: u32,
    pub template_family: &'static str,
    pub defaults: MonorepoDefaults,
    pub settings_parity: MonorepoSettingsParity,
    pub placeholders: Vec<TemplatePlaceholderSpec>,
    pub variants: Vec<MonorepoTemplateVariantDescriptor>,
}

/// Returns the deterministic picker catalog matching `templates/monorepo/templates-v1.json`.
#[must_use]
pub fn monorepo_template_catalog() -> MonorepoTemplateCatalog {
    MonorepoTemplateCatalog {
        schema_version: TEMPLATE_SCHEMA_VERSION,
        template_family: TEMPLATE_FAMILY,
        defaults: MonorepoDefaults {
            checkout_strategy: "on-demand-cache",
            push_allowed_default: false,
            shallow_depth: 1,
            idle_background_polling: false,
            enable_bloodv2_guards: false,
        },
        settings_parity: MonorepoSettingsParity {
            checkout_strategy_key: "monorepo.checkoutStrategy",
            checkout_strategy_options: ["on-demand-cache", "git-subtree"],
            default_push_allowed_key: "monorepo.defaultPushAllowed",
            shallow_depth_key: "monorepo.shallowDepth",
            shallow_depth_min: MIN_SHALLOW_DEPTH,
            shallow_depth_max: MAX_SHALLOW_DEPTH,
            enable_bloodv2_guards_key: "monorepo.enableBloodv2Guards",
        },
        placeholders: vec![
            TemplatePlaceholderSpec {
                key: "{{WORKSPACE_NAME}}",
                label: "Workspace name",
                default: "my-mono-repo",
                kind: "slug",
            },
            TemplatePlaceholderSpec {
                key: "{{OWNER_HANDLE}}",
                label: "Owner / Org handle",
                default: "your-org",
                kind: "slug",
            },
            TemplatePlaceholderSpec {
                key: "{{PRIMARY_REPO_ID}}",
                label: "Primary repository ID",
                default: "core-app",
                kind: "repo_id",
            },
            TemplatePlaceholderSpec {
                key: "{{PRIMARY_REPO_URL}}",
                label: "Primary repository HTTPS URL",
                default: "https://github.com/your-org/core-app.git",
                kind: "https_url",
            },
            TemplatePlaceholderSpec {
                key: "{{PRIMARY_BRANCH}}",
                label: "Default branch",
                default: "main",
                kind: "branch",
            },
        ],
        variants: MonorepoTemplateVariant::all().into_iter().map(MonorepoTemplateVariant::descriptor).collect(),
    }
}

/// One repository entry submitted for a dry-run monorepo scaffold plan.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MonorepoRepoEntry {
    pub id: String,
    pub url: String,
    pub default_branch: String,
    pub prefix: String,
    pub role: RepoRole,
    /// Fail-closed default: `false` when omitted.
    #[serde(default)]
    pub push_allowed: bool,
    #[serde(default)]
    pub allowed_push_branch: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// Input request for [`plan_monorepo_scaffold`] (dry-run only, zero FS writes).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MonorepoScaffoldRequest {
    pub workspace_name: String,
    pub owner_handle: String,
    pub variant: MonorepoTemplateVariant,
    /// Optional host CLI paired when `variant == MonorepoTemplateVariant::BloodV2`.
    #[serde(default)]
    pub host_cli_for_bloodv2: Option<MonorepoTemplateVariant>,
    /// Optional opt-in `contracts/manifest_guard.bv2` addon when `variant` is a host CLI (`default: false`).
    #[serde(default)]
    pub include_bloodv2_addon: bool,
    #[serde(default)]
    pub checkout_strategy: CheckoutStrategy,
    #[serde(default = "default_shallow_depth")]
    pub shallow_depth: u32,
    pub repositories: Vec<MonorepoRepoEntry>,
}

const fn default_shallow_depth() -> u32 {
    1
}

/// Category of one planned scaffold file (`Serialize`-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaffoldFileCategory {
    Common,
    ControlPlane,
    InvariantAddon,
    Protocol,
}

/// One ordered dry-run file plan entry (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScaffoldFilePlan {
    pub dest_path: String,
    pub template_source: &'static str,
    pub category: ScaffoldFileCategory,
    pub estimated_bytes: u64,
    pub estimated_tokens: u64,
    pub description: &'static str,
    pub dry_run: bool,
}

/// Summary descriptor for one validated repository entry (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedRepoSummary {
    pub id: String,
    pub kind: &'static str,
    pub access: &'static str,
    pub default_branch: String,
    pub prefix: String,
    pub license: String,
}

/// Complete deterministic dry-run scaffold plan (`Serialize`-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoScaffoldPlan {
    pub schema_version: u32,
    pub template_family: &'static str,
    pub dry_run: bool,
    pub workspace_name: String,
    pub owner_handle: String,
    pub variant: &'static str,
    pub paired_host_cli: Option<&'static str>,
    pub includes_bloodv2_addon: bool,
    pub requires_host_cli_pairing: bool,
    pub pairing_note: Option<&'static str>,
    pub checkout_strategy: &'static str,
    pub shallow_depth: u32,
    pub idle_background_polling: bool,
    pub rw_repo_count: usize,
    pub ro_repo_count: usize,
    pub repositories: Vec<PlannedRepoSummary>,
    pub files: Vec<ScaffoldFilePlan>,
    pub total_estimated_bytes: u64,
    pub total_estimated_tokens: u64,
    pub llms_txt_estimated_tokens: u64,
    pub llms_txt_budget_tokens: u64,
    pub unity_prompt_estimated_tokens: u64,
    pub unity_prompt_budget_tokens: u64,
    pub within_onboarding_token_budgets: bool,
}

/// Structured validation error returned by [`plan_monorepo_scaffold`] and individual validators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonorepoTemplateError {
    pub code: &'static str,
    pub field: String,
    pub message: String,
}

impl MonorepoTemplateError {
    fn new(code: &'static str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code, field: field.into(), message: message.into() }
    }
}

impl std::fmt::Display for MonorepoTemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.field, self.message)
    }
}

impl std::error::Error for MonorepoTemplateError {}

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validates a repository ID or slug against `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn validate_repo_id(id: &str) -> Result<(), MonorepoTemplateError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_REPO_ID_LEN {
        return Err(MonorepoTemplateError::new(
            "invalid_repo_id",
            "id",
            format!("must be 1..={MAX_REPO_ID_LEN} ASCII bytes matching ^[a-z0-9][a-z0-9_-]{{0,63}}$"),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(MonorepoTemplateError::new(
            "invalid_repo_id",
            "id",
            "must start with a lowercase ASCII letter or digit",
        ));
    }
    if !bytes[1..].iter().all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')) {
        return Err(MonorepoTemplateError::new(
            "invalid_repo_id",
            "id",
            "may only contain lowercase ASCII letters, digits, '_' or '-'",
        ));
    }
    Ok(())
}

/// Validates a manifest `prefix` as clean relative POSIX segments (`CWE-22`).
pub fn validate_prefix(prefix: &str) -> Result<(), MonorepoTemplateError> {
    if prefix.is_empty() || prefix.len() > MAX_PREFIX_LEN {
        return Err(MonorepoTemplateError::new(
            "invalid_prefix",
            "prefix",
            format!("must be 1..={MAX_PREFIX_LEN} bytes"),
        ));
    }
    if prefix.contains('\0') || has_control_char(prefix) {
        return Err(MonorepoTemplateError::new("invalid_prefix", "prefix", "contains null or control characters"));
    }
    if prefix.contains('\\') {
        return Err(MonorepoTemplateError::new("invalid_prefix", "prefix", "backslashes are not allowed"));
    }
    if prefix.starts_with('/') || prefix.ends_with('/') {
        return Err(MonorepoTemplateError::new(
            "invalid_prefix",
            "prefix",
            "must be relative without leading or trailing '/'",
        ));
    }
    if prefix.contains(':') {
        return Err(MonorepoTemplateError::new("invalid_prefix", "prefix", "drive letters and ':' are not allowed"));
    }
    for seg in prefix.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(MonorepoTemplateError::new(
                "invalid_prefix",
                "prefix",
                "empty, '.', and '..' path segments are rejected",
            ));
        }
        if !seg.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')) {
            return Err(MonorepoTemplateError::new(
                "invalid_prefix",
                "prefix",
                "segments may only contain ASCII letters, digits, '.', '_' or '-'",
            ));
        }
    }
    Ok(())
}

fn is_valid_host_and_port(hostport: &str) -> bool {
    if hostport.is_empty() || hostport.starts_with('-') || hostport.starts_with('.') {
        return false;
    }
    let (host, port_opt) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty() || host.starts_with('-') || host.ends_with('-') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    if !host.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-')) {
        return false;
    }
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !matches!(port.parse::<u16>(), Ok(1..=u16::MAX)) {
            return false;
        }
    }
    true
}

/// Validates a repository URL allowing `https://` and `ssh://` only.
pub fn validate_repo_url(url: &str) -> Result<(), MonorepoTemplateError> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(MonorepoTemplateError::new("invalid_url", "url", format!("must be 1..={MAX_URL_LEN} bytes")));
    }
    if url.starts_with('-') || has_control_char(url) || url.chars().any(char::is_whitespace) || url.contains('\\') {
        return Err(MonorepoTemplateError::new(
            "invalid_url",
            "url",
            "whitespace, control chars, backslashes, and leading '-' are rejected",
        ));
    }
    let (is_ssh, rest) = if let Some(r) = url.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("ssh://") {
        (true, r)
    } else {
        return Err(MonorepoTemplateError::new("invalid_url", "url", "only https:// and ssh:// URLs are allowed"));
    };

    let (authority, path_rest) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(MonorepoTemplateError::new("invalid_url", "url", "missing host in repository URL"));
    }

    let hostport = if let Some((userinfo, hp)) = authority.rsplit_once('@') {
        if !is_ssh {
            return Err(MonorepoTemplateError::new(
                "invalid_url",
                "url",
                "userinfo ('@') is forbidden in https:// repository URLs",
            ));
        }
        if userinfo != "git" || hp.contains('@') {
            return Err(MonorepoTemplateError::new(
                "invalid_url",
                "url",
                "ssh:// URLs may only omit userinfo or use bare 'git@' (no passwords or nested '@')",
            ));
        }
        hp
    } else {
        authority
    };

    if !is_valid_host_and_port(hostport) {
        return Err(MonorepoTemplateError::new("invalid_url", "url", "invalid host or port in repository URL"));
    }
    if !path_rest.starts_with('/') || path_rest.len() < 2 {
        return Err(MonorepoTemplateError::new("invalid_url", "url", "repository URL must include a non-empty path"));
    }
    if path_rest.contains(['?', '#']) {
        return Err(MonorepoTemplateError::new(
            "invalid_url",
            "url",
            "query strings and fragments are not allowed in repository URLs",
        ));
    }
    if path_rest.split('/').any(|seg| seg == "..") {
        return Err(MonorepoTemplateError::new("invalid_url", "url", "'..' segments are rejected in repository URLs"));
    }
    Ok(())
}

/// Validates a git branch name (`CWE-88` safe ref rules).
pub fn validate_branch(branch: &str, field: &str) -> Result<(), MonorepoTemplateError> {
    if branch.is_empty() || branch.len() > MAX_BRANCH_LEN {
        return Err(MonorepoTemplateError::new("invalid_branch", field, format!("must be 1..={MAX_BRANCH_LEN} bytes")));
    }
    if branch.starts_with('-')
        || branch.starts_with('/')
        || branch.starts_with('.')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || has_control_char(branch)
        || branch.chars().any(char::is_whitespace)
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.contains(['\\', '~', '^', ':', '?', '*', '['])
    {
        return Err(MonorepoTemplateError::new(
            "invalid_branch",
            field,
            "contains forbidden prefix, suffix, whitespace, control, or git-ref characters",
        ));
    }
    Ok(())
}

fn validate_metadata_token(value: &str, field: &str) -> Result<(), MonorepoTemplateError> {
    if value.is_empty() || value.len() > MAX_METADATA_STR_LEN || has_control_char(value) {
        return Err(MonorepoTemplateError::new(
            "invalid_metadata",
            field,
            format!("must be 1..={MAX_METADATA_STR_LEN} bytes without control chars"),
        ));
    }
    Ok(())
}

/// Conservative ceiling token estimate (`ceil(bytes / 4.0)`).
const fn estimate_tokens_from_bytes(bytes: u64) -> u64 {
    bytes.saturating_add(3) / 4
}

/// Adjusts a base template size linearly for placeholder substitutions without underflow/overflow.
fn estimate_substituted_bytes(base_bytes: u64, replacements: &[(&str, &str)]) -> u64 {
    let mut delta: i128 = 0;
    for (placeholder, value) in replacements {
        delta += value.len() as i128 - placeholder.len() as i128;
    }
    let adjusted = i128::from(base_bytes) + delta;
    if adjusted <= 0 {
        0
    } else {
        u64::try_from(adjusted).unwrap_or(u64::MAX)
    }
}

fn build_manifest_json_bytes(
    workspace_name: &str,
    strategy: CheckoutStrategy,
    repos: &[&MonorepoRepoEntry],
) -> Result<u64, MonorepoTemplateError> {
    let entries: Vec<Value> = repos
        .iter()
        .map(|r| {
            let allowed_branch: Value = if r.push_allowed {
                Value::String(r.allowed_push_branch.as_deref().unwrap_or(&r.default_branch).to_string())
            } else {
                Value::Null
            };
            let license = r.license.as_deref().unwrap_or("unspecified");
            json!({
                "id": r.id,
                "url": r.url,
                "branch": r.default_branch,
                "prefix": r.prefix,
                "kind": r.role.manifest_kind(),
                "push_allowed": r.push_allowed,
                "allowed_push_branch": allowed_branch,
                "license": license,
                "capabilities": r.capabilities,
                "depends_on": r.depends_on,
                "notes": "",
            })
        })
        .collect();

    let doc = json!({
        "schema_version": TEMPLATE_SCHEMA_VERSION,
        "workspace": workspace_name,
        "checkout_policy": {
            "strategy": strategy.id(),
            "cache_dir": ".cache/repos",
            "default_push_allowed": false,
            "canonical_memory": "docs/project-memory",
        },
        "repositories": entries,
    });

    serde_json::to_string_pretty(&doc)
        .map(|s| s.len() as u64)
        .map_err(|e| MonorepoTemplateError::new("serialize_error", "manifests/repositories.json", e.to_string()))
}

/// Produces a deterministic, zero-network, zero-FS-write dry-run scaffold plan for a context-saving monorepo.
pub fn plan_monorepo_scaffold(req: &MonorepoScaffoldRequest) -> Result<MonorepoScaffoldPlan, MonorepoTemplateError> {
    validate_repo_id(&req.workspace_name).map_err(|mut e| {
        e.field = "workspace_name".to_string();
        e
    })?;
    validate_repo_id(&req.owner_handle).map_err(|mut e| {
        e.field = "owner_handle".to_string();
        e
    })?;
    if !(MIN_SHALLOW_DEPTH..=MAX_SHALLOW_DEPTH).contains(&req.shallow_depth) {
        return Err(MonorepoTemplateError::new(
            "invalid_shallow_depth",
            "shallow_depth",
            format!("must be in {MIN_SHALLOW_DEPTH}..={MAX_SHALLOW_DEPTH}"),
        ));
    }
    if req.repositories.is_empty() || req.repositories.len() > MAX_REPOSITORIES {
        return Err(MonorepoTemplateError::new(
            "invalid_repositories",
            "repositories",
            format!("must contain 1..={MAX_REPOSITORIES} entries"),
        ));
    }

    // Validate BloodV2 pairing options cleanly.
    if req.variant == MonorepoTemplateVariant::BloodV2 {
        if let Some(host) = req.host_cli_for_bloodv2 {
            if !host.is_host_cli() {
                return Err(MonorepoTemplateError::new(
                    "invalid_host_cli",
                    "host_cli_for_bloodv2",
                    "must select a host CLI variant (python, typescript, go, or rust)",
                ));
            }
        }
    } else if req.host_cli_for_bloodv2.is_some() {
        return Err(MonorepoTemplateError::new(
            "invalid_host_cli",
            "host_cli_for_bloodv2",
            "only valid when variant is 'bloodv2'",
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut seen_prefixes = BTreeSet::new();
    let mut rw_repo_count = 0usize;
    let mut ro_repo_count = 0usize;
    let mut repo_refs = Vec::with_capacity(req.repositories.len());
    let mut repo_summaries = Vec::with_capacity(req.repositories.len());

    for (idx, repo) in req.repositories.iter().enumerate() {
        let prefix_label = format!("repositories[{idx}]");
        validate_repo_id(&repo.id).map_err(|mut e| {
            e.field = format!("{prefix_label}.id");
            e
        })?;
        if !seen_ids.insert(repo.id.as_str()) {
            return Err(MonorepoTemplateError::new(
                "duplicate_repo_id",
                format!("{prefix_label}.id"),
                format!("duplicate repository id {:?}", repo.id),
            ));
        }
        validate_repo_url(&repo.url).map_err(|mut e| {
            e.field = format!("{prefix_label}.url");
            e
        })?;
        validate_branch(&repo.default_branch, &format!("{prefix_label}.default_branch"))?;
        validate_prefix(&repo.prefix).map_err(|mut e| {
            e.field = format!("{prefix_label}.prefix");
            e
        })?;
        if !seen_prefixes.insert(repo.prefix.as_str()) {
            return Err(MonorepoTemplateError::new(
                "duplicate_prefix",
                format!("{prefix_label}.prefix"),
                format!("duplicate repository prefix {:?}", repo.prefix),
            ));
        }
        if repo.push_allowed && repo.role.is_read_only() {
            return Err(MonorepoTemplateError::new(
                "readonly_push_forbidden",
                format!("{prefix_label}.push_allowed"),
                format!("role '{}' cannot set push_allowed=true (fail-closed)", repo.role.manifest_kind()),
            ));
        }
        match (&repo.allowed_push_branch, repo.push_allowed) {
            (Some(_), false) => {
                return Err(MonorepoTemplateError::new(
                    "invalid_push_branch",
                    format!("{prefix_label}.allowed_push_branch"),
                    "must be omitted/null when push_allowed is false",
                ));
            }
            (Some(b), true) => {
                validate_branch(b, &format!("{prefix_label}.allowed_push_branch"))?;
            }
            (None, _) => {}
        }
        if let Some(license) = repo.license.as_deref() {
            validate_metadata_token(license, &format!("{prefix_label}.license"))?;
        }
        if repo.capabilities.len() > MAX_TAGS_PER_REPO {
            return Err(MonorepoTemplateError::new(
                "too_many_capabilities",
                format!("{prefix_label}.capabilities"),
                format!("must contain at most {MAX_TAGS_PER_REPO} entries"),
            ));
        }
        for (c_idx, cap) in repo.capabilities.iter().enumerate() {
            validate_metadata_token(cap, &format!("{prefix_label}.capabilities[{c_idx}]"))?;
        }
        if repo.depends_on.len() > MAX_TAGS_PER_REPO {
            return Err(MonorepoTemplateError::new(
                "too_many_dependencies",
                format!("{prefix_label}.depends_on"),
                format!("must contain at most {MAX_TAGS_PER_REPO} entries"),
            ));
        }
        for (d_idx, dep) in repo.depends_on.iter().enumerate() {
            validate_repo_id(dep).map_err(|mut e| {
                e.field = format!("{prefix_label}.depends_on[{d_idx}]");
                e
            })?;
        }

        if repo.push_allowed {
            rw_repo_count += 1;
        } else {
            ro_repo_count += 1;
        }

        repo_refs.push(repo);
        repo_summaries.push(PlannedRepoSummary {
            id: repo.id.clone(),
            kind: repo.role.manifest_kind(),
            access: if repo.push_allowed { "RW" } else { "RO" },
            default_branch: repo.default_branch.clone(),
            prefix: repo.prefix.clone(),
            license: repo.license.clone().unwrap_or_else(|| "unspecified".to_string()),
        });
    }

    let primary = &req.repositories[0];
    let agents_bytes = estimate_substituted_bytes(
        BASE_AGENTS_MD_BYTES,
        &[("{{WORKSPACE_NAME}}", &req.workspace_name), ("{{PRIMARY_REPO_ID}}", &primary.id)],
    );
    let llms_bytes = estimate_substituted_bytes(
        BASE_LLMS_TXT_BYTES,
        &[("{{WORKSPACE_NAME}}", &req.workspace_name), ("{{OWNER_HANDLE}}", &req.owner_handle)],
    );
    let manifest_bytes = build_manifest_json_bytes(&req.workspace_name, req.checkout_strategy, &repo_refs)?;

    let llms_tokens = estimate_tokens_from_bytes(llms_bytes);
    let unity_tokens = estimate_tokens_from_bytes(BASE_UNITY_PROMPT_BYTES);

    let mut files = vec![
        ScaffoldFilePlan {
            dest_path: "AGENTS.md".to_string(),
            template_source: "common/AGENTS.md.tmpl",
            category: ScaffoldFileCategory::Common,
            estimated_bytes: agents_bytes,
            estimated_tokens: estimate_tokens_from_bytes(agents_bytes),
            description: "Concise standing rules, safety guardrails, and on-demand checkout workflow.",
            dry_run: true,
        },
        ScaffoldFilePlan {
            dest_path: "llms.txt".to_string(),
            template_source: "common/llms.txt.tmpl",
            category: ScaffoldFileCategory::Common,
            estimated_bytes: llms_bytes,
            estimated_tokens: llms_tokens,
            description: "Short-context onboarding sheet for LLMs (< 800 tokens).",
            dry_run: true,
        },
        ScaffoldFilePlan {
            dest_path: ".gitignore".to_string(),
            template_source: "common/gitignore.tmpl",
            category: ScaffoldFileCategory::Common,
            estimated_bytes: BASE_GITIGNORE_BYTES,
            estimated_tokens: estimate_tokens_from_bytes(BASE_GITIGNORE_BYTES),
            description: "Ignores .cache/, secrets, model weights, and build outputs.",
            dry_run: true,
        },
        ScaffoldFilePlan {
            dest_path: "manifests/repositories.json".to_string(),
            template_source: "common/manifests/repositories.json.tmpl",
            category: ScaffoldFileCategory::Common,
            estimated_bytes: manifest_bytes,
            estimated_tokens: estimate_tokens_from_bytes(manifest_bytes),
            description: "Canonical repository inventory with push_allowed fail-closed policy.",
            dry_run: true,
        },
    ];

    let mut includes_bloodv2_addon = false;
    let mut requires_host_cli_pairing = false;
    let mut pairing_note = None;
    let mut paired_host_cli = None;

    match req.variant {
        MonorepoTemplateVariant::BloodV2 => {
            includes_bloodv2_addon = true;
            pairing_note = Some(BLOODV2_PAIRING_NOTE);
            if let Some(host) = req.host_cli_for_bloodv2 {
                paired_host_cli = Some(host.id());
                for spec in host.descriptor().files {
                    files.push(ScaffoldFilePlan {
                        dest_path: spec.dest.to_string(),
                        template_source: spec.src,
                        category: ScaffoldFileCategory::ControlPlane,
                        estimated_bytes: spec.base_bytes,
                        estimated_tokens: estimate_tokens_from_bytes(spec.base_bytes),
                        description: "Paired zero-dep host control-plane CLI for git/file/JSON IO.",
                        dry_run: true,
                    });
                }
            } else {
                requires_host_cli_pairing = true;
            }
            for spec in MonorepoTemplateVariant::BloodV2.descriptor().files {
                files.push(ScaffoldFilePlan {
                    dest_path: spec.dest.to_string(),
                    template_source: spec.src,
                    category: ScaffoldFileCategory::InvariantAddon,
                    estimated_bytes: spec.base_bytes,
                    estimated_tokens: estimate_tokens_from_bytes(spec.base_bytes),
                    description: "Pure BV2-IR v0.2 monorepo budget invariant guard (needs []).",
                    dry_run: true,
                });
            }
        }
        host => {
            for spec in host.descriptor().files {
                files.push(ScaffoldFilePlan {
                    dest_path: spec.dest.to_string(),
                    template_source: spec.src,
                    category: ScaffoldFileCategory::ControlPlane,
                    estimated_bytes: spec.base_bytes,
                    estimated_tokens: estimate_tokens_from_bytes(spec.base_bytes),
                    description: "Zero-dependency control-plane CLI (validate-manifest, status, plan-unity).",
                    dry_run: true,
                });
            }
            if req.include_bloodv2_addon {
                includes_bloodv2_addon = true;
                pairing_note = Some(BLOODV2_PAIRING_NOTE);
                for spec in MonorepoTemplateVariant::BloodV2.descriptor().files {
                    files.push(ScaffoldFilePlan {
                        dest_path: spec.dest.to_string(),
                        template_source: spec.src,
                        category: ScaffoldFileCategory::InvariantAddon,
                        estimated_bytes: spec.base_bytes,
                        estimated_tokens: estimate_tokens_from_bytes(spec.base_bytes),
                        description: "Optional pure BV2-IR v0.2 monorepo budget invariant guard (needs []).",
                        dry_run: true,
                    });
                }
            }
        }
    }

    files.push(ScaffoldFilePlan {
        dest_path: "UNITY-PERSPECTIVE-PROMPT.md".to_string(),
        template_source: "UNITY-PERSPECTIVE-PROMPT.md",
        category: ScaffoldFileCategory::Protocol,
        estimated_bytes: BASE_UNITY_PROMPT_BYTES,
        estimated_tokens: unity_tokens,
        description: "Reusable cross-repo brainstorming & propagation protocol (< 1,500 tokens).",
        dry_run: true,
    });

    let total_estimated_bytes = files.iter().fold(0u64, |acc, f| acc.saturating_add(f.estimated_bytes));
    let total_estimated_tokens = files.iter().fold(0u64, |acc, f| acc.saturating_add(f.estimated_tokens));
    let within_onboarding_token_budgets = llms_tokens < LLMS_TXT_MAX_TOKENS && unity_tokens < UNITY_PROMPT_MAX_TOKENS;

    Ok(MonorepoScaffoldPlan {
        schema_version: TEMPLATE_SCHEMA_VERSION,
        template_family: TEMPLATE_FAMILY,
        dry_run: true,
        workspace_name: req.workspace_name.clone(),
        owner_handle: req.owner_handle.clone(),
        variant: req.variant.id(),
        paired_host_cli,
        includes_bloodv2_addon,
        requires_host_cli_pairing,
        pairing_note,
        checkout_strategy: req.checkout_strategy.id(),
        shallow_depth: req.shallow_depth,
        idle_background_polling: false,
        rw_repo_count,
        ro_repo_count,
        repositories: repo_summaries,
        files,
        total_estimated_bytes,
        total_estimated_tokens,
        llms_txt_estimated_tokens: llms_tokens,
        llms_txt_budget_tokens: LLMS_TXT_MAX_TOKENS,
        unity_prompt_estimated_tokens: unity_tokens,
        unity_prompt_budget_tokens: UNITY_PROMPT_MAX_TOKENS,
        within_onboarding_token_budgets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_repo(id: &str, role: RepoRole, push_allowed: bool) -> MonorepoRepoEntry {
        MonorepoRepoEntry {
            id: id.to_string(),
            url: format!("https://github.com/your-org/{id}.git"),
            default_branch: "main".to_string(),
            prefix: format!("projects/{id}"),
            role,
            push_allowed,
            allowed_push_branch: push_allowed.then(|| "main".to_string()),
            license: Some("Apache-2.0".to_string()),
            capabilities: vec!["core".to_string()],
            depends_on: vec![],
        }
    }

    fn base_request(variant: MonorepoTemplateVariant) -> MonorepoScaffoldRequest {
        MonorepoScaffoldRequest {
            workspace_name: "my-mono-repo".to_string(),
            owner_handle: "your-org".to_string(),
            variant,
            host_cli_for_bloodv2: None,
            include_bloodv2_addon: false,
            checkout_strategy: CheckoutStrategy::OnDemandCache,
            shallow_depth: 1,
            repositories: vec![
                sample_repo("core-app", RepoRole::FirstParty, true),
                sample_repo("upstream-ref", RepoRole::Upstream, false),
            ],
        }
    }

    #[test]
    fn catalog_matches_templates_v1_contract() {
        let cat = monorepo_template_catalog();
        assert_eq!(cat.schema_version, 1);
        assert_eq!(cat.template_family, "nexus-context-saving-monorepo");
        assert!(!cat.defaults.push_allowed_default);
        assert!(!cat.defaults.idle_background_polling);
        assert!(!cat.defaults.enable_bloodv2_guards);
        assert_eq!(cat.defaults.checkout_strategy, "on-demand-cache");
        assert_eq!(cat.defaults.shallow_depth, 1);
        assert_eq!(cat.settings_parity.checkout_strategy_key, "monorepo.checkoutStrategy");
        assert_eq!(cat.settings_parity.enable_bloodv2_guards_key, "monorepo.enableBloodv2Guards");

        let ids: Vec<&str> = cat.variants.iter().map(|v| v.id).collect();
        assert_eq!(ids, vec!["python", "typescript", "go", "rust", "bloodv2"]);
        assert!(cat.variants[0].recommended);
        assert!(cat.variants.iter().all(|v| v.external_deps == 0));

        let bv2 = cat.variants.iter().find(|v| v.id == "bloodv2").unwrap();
        assert_eq!(bv2.role, "invariant-spec");
        assert_eq!(bv2.pair_with, vec!["python", "typescript", "go", "rust"]);
        assert!(bv2.notes.contains("does not yet provide stdlib JSON"));
    }

    #[test]
    fn plan_covers_all_five_variants_in_expected_order_and_budgets() {
        let expected_control: &[(MonorepoTemplateVariant, Vec<&str>)] = &[
            (MonorepoTemplateVariant::Python, vec!["tools/workspace/repo_ctl.py"]),
            (MonorepoTemplateVariant::TypeScript, vec!["tools/workspace/repo-ctl.mjs"]),
            (MonorepoTemplateVariant::Go, vec!["tools/workspace/go.mod", "tools/workspace/main.go"]),
            (MonorepoTemplateVariant::Rust, vec!["tools/workspace/Cargo.toml", "tools/workspace/src/main.rs"]),
            (MonorepoTemplateVariant::BloodV2, vec!["contracts/manifest_guard.bv2", "contracts/README.md"]),
        ];

        for (variant, middle) in expected_control {
            let plan = plan_monorepo_scaffold(&base_request(*variant)).unwrap();
            assert!(plan.dry_run);
            assert!(!plan.idle_background_polling);
            assert_eq!(plan.rw_repo_count, 1);
            assert_eq!(plan.ro_repo_count, 1);
            assert!(plan.within_onboarding_token_budgets);
            assert!(plan.llms_txt_estimated_tokens < LLMS_TXT_MAX_TOKENS);
            assert!(plan.unity_prompt_estimated_tokens < UNITY_PROMPT_MAX_TOKENS);
            assert!(plan.files.iter().all(|f| f.dry_run));

            let mut expected = vec!["AGENTS.md", "llms.txt", ".gitignore", "manifests/repositories.json"];
            expected.extend(middle.iter().copied());
            expected.push("UNITY-PERSPECTIVE-PROMPT.md");
            let actual: Vec<&str> = plan.files.iter().map(|f| f.dest_path.as_str()).collect();
            assert_eq!(actual, expected);

            let expected_total_bytes: u64 = plan.files.iter().map(|f| f.estimated_bytes).sum();
            assert_eq!(plan.total_estimated_bytes, expected_total_bytes);

            if *variant == MonorepoTemplateVariant::BloodV2 {
                assert!(plan.includes_bloodv2_addon);
                assert!(plan.requires_host_cli_pairing);
                assert!(plan.pairing_note.unwrap().contains("pair it with a host CLI"));
            } else {
                assert!(!plan.includes_bloodv2_addon);
                assert!(!plan.requires_host_cli_pairing);
                assert!(plan.pairing_note.is_none());
            }
        }
    }

    #[test]
    fn bloodv2_pairing_and_addon_modes_work_and_validate() {
        let mut req = base_request(MonorepoTemplateVariant::BloodV2);
        req.host_cli_for_bloodv2 = Some(MonorepoTemplateVariant::Rust);
        let plan = plan_monorepo_scaffold(&req).unwrap();
        assert_eq!(plan.paired_host_cli, Some("rust"));
        assert!(plan.includes_bloodv2_addon);
        assert!(!plan.requires_host_cli_pairing);
        let dests: Vec<&str> = plan.files.iter().map(|f| f.dest_path.as_str()).collect();
        assert!(dests.contains(&"tools/workspace/src/main.rs"));
        assert!(dests.contains(&"contracts/manifest_guard.bv2"));

        // Reject pairing BloodV2 with itself
        req.host_cli_for_bloodv2 = Some(MonorepoTemplateVariant::BloodV2);
        assert_eq!(plan_monorepo_scaffold(&req).unwrap_err().code, "invalid_host_cli");

        // Reject host_cli_for_bloodv2 when variant is already a host CLI
        let mut bad_host = base_request(MonorepoTemplateVariant::Python);
        bad_host.host_cli_for_bloodv2 = Some(MonorepoTemplateVariant::Go);
        assert_eq!(plan_monorepo_scaffold(&bad_host).unwrap_err().code, "invalid_host_cli");

        // Allow optional addon on a host CLI
        let mut with_addon = base_request(MonorepoTemplateVariant::Python);
        with_addon.include_bloodv2_addon = true;
        let addon_plan = plan_monorepo_scaffold(&with_addon).unwrap();
        assert!(addon_plan.includes_bloodv2_addon);
        assert!(addon_plan.files.iter().any(|f| f.dest_path == "contracts/manifest_guard.bv2"));
    }

    #[test]
    fn validators_reject_repo_id_prefix_url_branch_and_readonly_push() {
        // Repo IDs
        assert!(validate_repo_id("a").is_ok());
        assert!(validate_repo_id("core_app-01").is_ok());
        assert!(validate_repo_id(&"a".repeat(64)).is_ok());
        for bad in ["", "Core", "-lead", "_lead", "has space", "bad/id", "bad.id", &"a".repeat(65)] {
            assert!(validate_repo_id(bad).is_err(), "expected repo_id reject: {bad:?}");
        }

        // Duplicate repo ID
        let mut dup = base_request(MonorepoTemplateVariant::Python);
        dup.repositories[1].id = "core-app".to_string();
        assert_eq!(plan_monorepo_scaffold(&dup).unwrap_err().code, "duplicate_repo_id");

        // CWE-22 prefixes
        assert!(validate_prefix("projects/core-app").is_ok());
        assert!(validate_prefix("third_party/upstream/ref.v1").is_ok());
        for bad in [
            "",
            "../escape",
            "projects/../escape",
            "/etc/passwd",
            "\\windows\\system32",
            "projects\\sub",
            "C:/repos/app",
            "C:app",
            "projects//double",
            "projects/./dot",
            "projects/core\0app",
            "projects/core\napp",
            "projects/trailing/",
            "projects/with space",
        ] {
            assert!(validate_prefix(bad).is_err(), "expected prefix reject: {bad:?}");
        }

        // URLs
        assert!(validate_repo_url("https://github.com/org/repo.git").is_ok());
        assert!(validate_repo_url("ssh://github.com/org/repo.git").is_ok());
        assert!(validate_repo_url("ssh://git@github.com/org/repo.git").is_ok());
        assert!(validate_repo_url("ssh://git@git.example.com:2222/org/repo.git").is_ok());
        for bad in [
            "",
            "file:///etc/passwd",
            "http://github.com/org/repo.git",
            "git://github.com/org/repo.git",
            "ext::sh -c id",
            "git@github.com:org/repo.git",
            "https://user:pass@github.com/org/repo.git",
            "https://evil.com@github.com/org/repo.git",
            "ssh://user:pass@github.com/org/repo.git",
            "ssh://admin@github.com/org/repo.git",
            "https://github.com/org/repo.git --upload-pack=sh",
            "https://github.com/org/repo.git\n",
            "https://-evil/org/repo.git",
            "https:///org/repo.git",
            "https://github.com",
            "https://github.com/org/../secret",
            "https://github.com/org/repo.git?x=1",
            "https://github.com\\org\\repo.git",
        ] {
            assert!(validate_repo_url(bad).is_err(), "expected url reject: {bad:?}");
        }

        // Branches (CWE-88)
        assert!(validate_branch("main", "default_branch").is_ok());
        assert!(validate_branch("release/v1.2", "default_branch").is_ok());
        for bad in [
            "",
            "-u",
            "--upload-pack=x",
            "feat..bad",
            "has space",
            "tab\there",
            "ctrl\x07",
            "/lead",
            "trail/",
            "bad.lock",
            "a//b",
            "a@{0}",
            "a~1",
            "a:b",
            "a\\b",
        ] {
            assert!(validate_branch(bad, "default_branch").is_err(), "expected branch reject: {bad:?}");
        }

        // Fail-closed push_allowed for read-only / upstream / archived
        for role in [RepoRole::ReadOnly, RepoRole::Upstream, RepoRole::Archived] {
            let mut req = base_request(MonorepoTemplateVariant::Python);
            req.repositories[1] = sample_repo("ro-repo", role, true);
            assert_eq!(plan_monorepo_scaffold(&req).unwrap_err().code, "readonly_push_forbidden");
        }

        // Deserialize defaults push_allowed to false (fail-closed) and accepts third-party-upstream alias
        let entry: MonorepoRepoEntry = serde_json::from_str(
            r#"{"id":"ext","url":"https://github.com/org/ext.git","default_branch":"main","prefix":"third_party/ext","role":"third-party-upstream"}"#,
        )
        .unwrap();
        assert!(!entry.push_allowed);
        assert_eq!(entry.role, RepoRole::Upstream);
    }

    #[test]
    fn scaffold_plan_json_is_deterministic() {
        let req = base_request(MonorepoTemplateVariant::Rust);
        let p1 = plan_monorepo_scaffold(&req).unwrap();
        let p2 = plan_monorepo_scaffold(&req).unwrap();
        assert_eq!(p1, p2);
        let j1 = serde_json::to_string(&p1).unwrap();
        let j2 = serde_json::to_string(&p2).unwrap();
        assert_eq!(j1, j2);

        let c1 = serde_json::to_string(&monorepo_template_catalog()).unwrap();
        let c2 = serde_json::to_string(&monorepo_template_catalog()).unwrap();
        assert_eq!(c1, c2);
    }
}
