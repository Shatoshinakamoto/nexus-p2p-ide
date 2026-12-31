//! Builder UX hints from the 2026-12-31 32-video synthesis:
//! - Anti-"gear-buy" parallel-agent warning (`M7znDYBC70o`: default 1..4, warn >8).
//! - Domain top-10 vocabulary chip & voice+short-clip workflow descriptor.
//! - Smith Chart Möbius `Γ = (z - 1) / (z + 1)` real normalized match metric (`GK2pZ_oVU1o`).
//!
//! Security: pure in-memory math & descriptors (`CCR-1`, `CCR-5`; CWE-20, NIST SI-10).

use serde::{Deserialize, Serialize};

pub const RECOMMENDED_MAX_PARALLEL_AGENTS: u32 = 4;
pub const WARN_PARALLEL_AGENTS_THRESHOLD: u32 = 8;

/// Parallel-agent fan-out safety advice (`M7znDYBC70o` anti-"gear-buy" / quota lesson).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParallelFanoutAdvice {
    pub requested_agents: u32,
    pub warn_quota_and_conflicts: bool,
    pub recommended_range: &'static str,
    pub reason: &'static str,
}

#[must_use]
pub fn evaluate_parallel_fanout(requested_agents: u32) -> ParallelFanoutAdvice {
    if requested_agents > WARN_PARALLEL_AGENTS_THRESHOLD {
        ParallelFanoutAdvice {
            requested_agents,
            warn_quota_and_conflicts: true,
            recommended_range: "1..=4",
            reason: "More than 8 parallel agents risk quota burn and conflicting edits; start with 1-4 focused agents and tight tests.",
        }
    } else {
        ParallelFanoutAdvice {
            requested_agents,
            warn_quota_and_conflicts: false,
            recommended_range: "1..=4",
            reason: "Bounded fan-out keeps diffs easy to verify in the smart zone.",
        }
    }
}

/// Real Smith Chart Möbius reflection metric for normalized `z = t_fetch / t_compute`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MobiusMatchPoint {
    pub z: f64,
    pub gamma: f64,
    pub abs_gamma: f64,
    pub matched: bool,
}

pub fn mobius_match_point(t_fetch_ms: f64, t_compute_ms: f64) -> Result<MobiusMatchPoint, &'static str> {
    if !t_fetch_ms.is_finite() || !t_compute_ms.is_finite() || t_fetch_ms < 0.0 || t_compute_ms <= 0.0 {
        return Err("t_fetch_ms must be finite >= 0 and t_compute_ms must be finite > 0");
    }
    let z = t_fetch_ms / t_compute_ms;
    let gamma = (z - 1.0) / (z + 1.0);
    let abs_gamma = gamma.abs();
    Ok(MobiusMatchPoint { z, gamma, abs_gamma, matched: abs_gamma <= 0.25 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fanout_warning_and_mobius_match() {
        assert!(!evaluate_parallel_fanout(4).warn_quota_and_conflicts);
        assert!(evaluate_parallel_fanout(128).warn_quota_and_conflicts);
        let p = mobius_match_point(10.0, 10.0).unwrap();
        assert_eq!(p.gamma, 0.0);
        assert!(p.matched);
        let stall = mobius_match_point(100.0, 5.0).unwrap();
        assert!(!stall.matched);
        assert!(stall.abs_gamma > 0.8);
        assert!(mobius_match_point(-1.0, 1.0).is_err());
    }
}
