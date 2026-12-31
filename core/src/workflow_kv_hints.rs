//! 7-step AI coding workflow checklist, honest 4-bucket `HorizonKV` readout,
//! and OpenLife `PAUSED_NEEDS_HUMAN` status badge helpers (`CCR-1`, `CCR-2`, `CCR-5`).
//!
//! Security controls:
//! - Pure in-memory validation and formatting; zero background polling (`CCR-5`).
//! - Never bypasses CAPTCHA/anti-bot gates (always maps to `PausedNeedsHuman`).
//! - Reports all four KV memory buckets honestly (`ashhart/HKV/issues/1`).
//! - CWE-20, CWE-190, CWE-754; NIST SP 800-53 SI-10/SC-5; OWASP ASVS L2 V5.1.

use serde::{Deserialize, Serialize};

/// One step in the streamlined human+AI engineering workflow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowStepDescriptor {
    pub id: &'static str,
    pub order: u8,
    pub title: &'static str,
    pub requires_human_gate: bool,
    pub summary: &'static str,
}

/// Returns the 7-step workflow checklist (Grill-with-Docs -> Durable Retro).
#[must_use]
pub fn default_workflow_steps() -> Vec<WorkflowStepDescriptor> {
    vec![
        WorkflowStepDescriptor {
            id: "grill-with-docs",
            order: 1,
            title: "Grill with Docs (Smart Zone)",
            requires_human_gate: true,
            summary: "Restate goal and top-3 assumptions into a compact spec before coding.",
        },
        WorkflowStepDescriptor {
            id: "deep-module-contract",
            order: 2,
            title: "Deep Module & Binary Checklist",
            requires_human_gate: false,
            summary: "Define needs/fails/provide bounds and pass/fail checks.",
        },
        WorkflowStepDescriptor {
            id: "worktree-wave",
            order: 3,
            title: "Worktree-Isolated Parallel Execution",
            requires_human_gate: false,
            summary: "Run disjoint file claims in isolated worktrees/sandboxes.",
        },
        WorkflowStepDescriptor {
            id: "trust-ladder-check",
            order: 4,
            title: "Fast Trust-Ladder Check",
            requires_human_gate: false,
            summary: "Scoped type/syntax/unit checks (affected_tests / dev-check compilers).",
        },
        WorkflowStepDescriptor {
            id: "hostile-cross-model",
            order: 5,
            title: "Hostile Cross-Model Review",
            requires_human_gate: false,
            summary: "Rival model family + Anti-Goodhart shadow/fuzz checks.",
        },
        WorkflowStepDescriptor {
            id: "merge-danger-gate",
            order: 6,
            title: "Review by Merge Danger",
            requires_human_gate: true,
            summary: "Human approval required on auth, wallets, releases, and one-way doors.",
        },
        WorkflowStepDescriptor {
            id: "durable-retro",
            order: 7,
            title: "Durable Checkpoint & Retro",
            requires_human_gate: false,
            summary: "Persist wave snapshot and concise memory update before sleep.",
        },
    ]
}

/// Honest 4-bucket memory breakdown following `ashhart/HKV/issues/1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KvFourBucketReadout {
    pub model_weights_bytes: u64,
    pub ssm_linear_state_bytes: u64,
    pub active_hot_kv_bytes: u64,
    pub cold_ssd_paged_bytes: u64,
}

impl KvFourBucketReadout {
    /// Returns live RAM/VRAM bytes (weights + SSM state + active hot KV) with saturating math.
    #[must_use]
    pub fn total_live_ram_vram_bytes(&self) -> u64 {
        self.model_weights_bytes.saturating_add(self.ssm_linear_state_bytes).saturating_add(self.active_hot_kv_bytes)
    }

    /// Refuses misleading zero-weights / zero-hot-KV headline reporting when SSD cache is active.
    pub fn validate_honest(&self) -> Result<(), &'static str> {
        if self.model_weights_bytes == 0 {
            return Err("model_weights_bytes must be > 0 for honest memory reporting");
        }
        if self.cold_ssd_paged_bytes > 0 && self.active_hot_kv_bytes == 0 {
            return Err("active_hot_kv_bytes must be reported when cold_ssd_paged_bytes > 0");
        }
        Ok(())
    }
}

/// Autonomous agent pause badge surfaced in the IDE sidebar (zero background polling).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentPauseBadge {
    RunningBounded,
    PausedNeedsHumanCaptcha,
    PausedOneWayDoor,
    StoppedBudgetExhausted,
    QuarantinedUnsolicitedToken,
}

/// Classifies an autonomous agent event into its fail-closed badge state.
#[must_use]
pub fn classify_pause_badge(
    captcha_required: bool,
    one_way_door: bool,
    budget_remaining_micro_usd: i64,
    unsolicited_token_seen: bool,
) -> AgentPauseBadge {
    if captcha_required {
        AgentPauseBadge::PausedNeedsHumanCaptcha
    } else if unsolicited_token_seen {
        AgentPauseBadge::QuarantinedUnsolicitedToken
    } else if one_way_door {
        AgentPauseBadge::PausedOneWayDoor
    } else if budget_remaining_micro_usd <= 0 {
        AgentPauseBadge::StoppedBudgetExhausted
    } else {
        AgentPauseBadge::RunningBounded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_steps_and_honest_kv_and_badges() {
        let steps = default_workflow_steps();
        assert_eq!(steps.len(), 7);
        assert!(steps[0].requires_human_gate);
        assert!(steps[5].requires_human_gate);

        let bad = KvFourBucketReadout {
            model_weights_bytes: 0,
            ssm_linear_state_bytes: 0,
            active_hot_kv_bytes: 52,
            cold_ssd_paged_bytes: 11_000,
        };
        assert!(bad.validate_honest().is_err());

        let partial = KvFourBucketReadout {
            model_weights_bytes: 20_000,
            ssm_linear_state_bytes: 500,
            active_hot_kv_bytes: 0,
            cold_ssd_paged_bytes: 11_000,
        };
        assert!(partial.validate_honest().is_err());

        let ok = KvFourBucketReadout {
            model_weights_bytes: 20_000_000_000,
            ssm_linear_state_bytes: 2_000_000_000,
            active_hot_kv_bytes: 54_000_000,
            cold_ssd_paged_bytes: 11_000_000_000,
        };
        assert!(ok.validate_honest().is_ok());
        assert_eq!(ok.total_live_ram_vram_bytes(), 22_054_000_000);

        assert_eq!(classify_pause_badge(true, false, 100, false), AgentPauseBadge::PausedNeedsHumanCaptcha);
        assert_eq!(classify_pause_badge(false, false, 100, true), AgentPauseBadge::QuarantinedUnsolicitedToken);
        assert_eq!(classify_pause_badge(false, true, 100, false), AgentPauseBadge::PausedOneWayDoor);
        assert_eq!(classify_pause_badge(false, false, 0, false), AgentPauseBadge::StoppedBudgetExhausted);
        assert_eq!(classify_pause_badge(false, false, 50, false), AgentPauseBadge::RunningBounded);
    }
}
