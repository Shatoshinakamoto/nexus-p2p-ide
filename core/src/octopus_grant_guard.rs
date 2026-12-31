//! octopus_grant_guard -- Pure, recomputed effective-grant formation & non-blocking observer error settlement.
//!
//! Clean-room adaptation of patterns audited in `miuuyy/Octopus-SI-OS` (`947f799`, MIT):
//!   * Policy is never trusted from a mutable run record; effective authority is deterministically
//!     recomputed at every wake by intersecting static worker ceiling x nested EE chain x run bindings.
//!   * Refusals emit structured [`GrantRefusal`] rows for append-only audit logs (never silent drops).
//!   * Malformed or rejected background observer outcomes settle as [`CaptureErrorRecord`]
//!     (`memory.capture.error`) so one bad observation never stalls the autonomous queue.
//!
//! Security: pure in-memory data checks (`CCR-1`, `CCR-5`; CWE-285, CWE-863, NIST AC-6/AU-9).

use serde::Serialize;
use std::collections::BTreeSet;

/// Structured refusal row emitted when a requested capability exceeds the recomputed grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantRefusal {
    pub capability: String,
    pub reason: &'static str,
    pub narrowed_at_layer: &'static str,
}

/// Result of recomputing effective permissions from immutable descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveGrant {
    pub granted: BTreeSet<String>,
    pub refusals: Vec<GrantRefusal>,
}

/// Deterministically intersects `worker_ceiling`, every nested scope in `ee_chain`, and `run_bindings`.
/// Nested scopes may only narrow authority — never widen beyond `worker_ceiling`.
/// Every item in `requested` outside the final intersection yields an explicit [`GrantRefusal`].
#[must_use]
pub fn recompute_effective_grant(
    worker_ceiling: &[&str],
    ee_chain: &[&[&str]],
    run_bindings: &[&str],
    requested: &[&str],
) -> EffectiveGrant {
    let ceiling: BTreeSet<String> =
        worker_ceiling.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mut allowed = ceiling.clone();
    let mut narrowed_ee: Vec<BTreeSet<String>> = Vec::with_capacity(ee_chain.len());
    for scope in ee_chain {
        let set: BTreeSet<String> = scope.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        allowed.retain(|cap| set.contains(cap));
        narrowed_ee.push(set);
    }
    let bindings: BTreeSet<String> =
        run_bindings.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    allowed.retain(|cap| bindings.contains(cap));

    let mut granted = BTreeSet::new();
    let mut refusals = Vec::new();
    for raw in requested {
        let cap = raw.trim();
        if cap.is_empty() {
            continue;
        }
        if allowed.contains(cap) {
            granted.insert(cap.to_string());
        } else if !ceiling.contains(cap) {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "outside_worker_ceiling",
                narrowed_at_layer: "worker_ceiling",
            });
        } else if narrowed_ee.iter().any(|s| !s.contains(cap)) {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "narrowed_by_ee_chain",
                narrowed_at_layer: "ee_chain",
            });
        } else {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "missing_run_binding",
                narrowed_at_layer: "run_bindings",
            });
        }
    }
    EffectiveGrant { granted, refusals }
}

/// Non-blocking settlement record for a malformed or verifier-refused background observer output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureErrorRecord {
    pub kind: &'static str,
    pub source_seq: u64,
    pub reason: String,
    pub blocks_queue: bool,
    pub emits_success_mark: bool,
}

/// Creates a `memory.capture.error` poison-pill record that advances the queue without forging a success mark.
pub fn settle_observer_error(source_seq: u64, reason: &str) -> Result<CaptureErrorRecord, &'static str> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err("reason must not be empty");
    }
    let bounded: String = trimmed.chars().take(512).collect();
    Ok(CaptureErrorRecord {
        kind: "memory.capture.error",
        source_seq,
        reason: bounded,
        blocks_queue: false,
        emits_success_mark: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recomputes_narrowing_intersection_and_records_refusals() {
        let ceiling = ["fs.read", "fs.meta", "fs.write", "net.http"];
        let ee_root = ["fs.read", "fs.meta", "fs.write"];
        let ee_sub = ["fs.read", "fs.meta", "net.http"]; // attempts to widen net.http — must NOT work!
        let bindings = ["fs.read"];
        let req = ["fs.read", "fs.meta", "fs.write", "net.http", "proc.exec"];
        let eff = recompute_effective_grant(&ceiling, &[&ee_root, &ee_sub], &bindings, &req);
        assert_eq!(eff.granted, BTreeSet::from(["fs.read".to_string()]));
        assert_eq!(eff.refusals.len(), 4);
        assert_eq!(eff.refusals[0].narrowed_at_layer, "run_bindings");
        assert_eq!(eff.refusals[1].narrowed_at_layer, "ee_chain");
        assert_eq!(eff.refusals[2].narrowed_at_layer, "ee_chain");
        assert_eq!(eff.refusals[3].narrowed_at_layer, "worker_ceiling");
    }

    #[test]
    fn observer_error_settles_without_blocking_or_marking_success() {
        let rec = settle_observer_error(42, "malformed JSON outcome").unwrap();
        assert_eq!(rec.kind, "memory.capture.error");
        assert_eq!(rec.source_seq, 42);
        assert!(!rec.blocks_queue);
        assert!(!rec.emits_success_mark);
        assert!(settle_observer_error(1, "   ").is_err());
    }
}
