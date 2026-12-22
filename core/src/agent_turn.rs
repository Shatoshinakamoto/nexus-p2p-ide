//! agent_turn.rs -- one Agent chat turn with its budget (SHP-14) and path locks (SHP-1) around it
//! (docs/features/task-budgets.md, docs/features/agent-path-locks.md).
//!
//! Purpose: the order of the hooks lives here, not in the Tauri shell, so it is tested against a real HTTP fake gateway
//! (core/tests/agent_turn.rs): reserve a budget turn -> run the model steps, claiming each path before a change to it is
//! proposed -> release the turn's locks -> settle the budget turn, or give it back when the gateway refused it. It also
//! holds the lock check for the moment a proposal really reaches the disk ([`accept_change`]).
//!
//! Inputs and trust boundaries: tool calls are untrusted model output (checked in `agent.rs`); holder ids in the lock
//! table were written by other agents and are allow-listed (`agent_locks::holder_ok`) before they appear in a message.
//!
//! Security controls: CWE-400/CWE-770 (over budget is refused before anything is sent; every model step's prompt is
//! counted), CWE-362/CWE-367 (locks before proposals and before writes; the version check on write stays), CWE-833 (never
//! waits for a lock), fixed-word audit lines only (NIST AU-3, CWE-117, CWE-532). The locks are advisory: approvals and
//! workspace confinement do not depend on them.
//!
//! Dependencies: std, serde_json; agent, agent_locks, budgets, client, context and workspace of this crate.

use crate::agent::{self, AgentEvent, ExtraFn, Pending, RunFn, Seams, StepFn, TurnEnd};
use crate::agent_locks::{TurnLocks, WriteClaim};
use crate::budgets::{BudgetError, Ledger};
use crate::client::{Msg, NetError};
use crate::workspace::{Workspace, WsError};
use serde_json::Value;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Writes one audit line from two fixed words.
pub type AuditFn = fn(&'static str, &'static str);

/// The root agent id of the chat task's ledger.
const ROOT: &str = "root";

/// One turn reserved in the task budget. [`BudgetTurn::run`] settles it; dropping it before that gives the turn back,
/// so no early return can leak a reservation.
pub struct BudgetTurn<'a> {
    ledger: &'a Mutex<Option<Ledger>>,
    /// True while a reservation is open (false when no budget is set).
    open: bool,
    audit: AuditFn,
}

/// What a turn works on and the shell's optional tools.
pub struct TurnCall<'a, 's, 'r, 'x> {
    pub ws: &'a Workspace,
    pub pending: &'a mut Pending,
    pub history: &'a [Msg],
    pub locks: &'a TurnLocks,
    pub runner: Option<&'s mut RunFn<'r>>,
    pub extra: Option<&'s mut ExtraFn<'x>>,
}

/// Estimated tokens of one request: message text and tool-call arguments (`context::estimate`).
fn request_tokens(msgs: &[Value]) -> u64 {
    let texts = msgs.iter().filter_map(|m| m["content"].as_str());
    let calls = msgs
        .iter()
        .filter_map(|m| m["tool_calls"].as_array())
        .flatten()
        .filter_map(|c| c["function"]["arguments"].as_str());
    crate::context::estimate(texts.chain(calls))
}

/// "a, b and 2 more": holders for a message (ids are allow-listed, at most three are named).
fn names(by: &[String]) -> String {
    let shown = by.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if by.len() > 3 {
        format!("{shown} and {} more", by.len() - 3)
    } else {
        shown
    }
}

impl<'a> BudgetTurn<'a> {
    /// Reserves one turn BEFORE anything is dispatched; without a budget nothing is counted. `Err` is the message for
    /// the person: the turn must not be sent (a limit is reached, or the budget is paused).
    ///
    /// Security: checked before dispatch, so no prompt goes out over budget (CWE-400).
    pub fn reserve(ledger: &'a Mutex<Option<Ledger>>, audit: AuditFn) -> Result<BudgetTurn<'a>, String> {
        let mut l = ledger.lock().map_err(|_| "internal error".to_string())?;
        let open = match l.as_mut() {
            None => false,
            Some(led) => match led.reserve(ROOT) {
                Ok(()) => true,
                Err(e) => {
                    if matches!(e, BudgetError::Exhausted(_)) {
                        audit("budget", "reached");
                    }
                    return Err(e.message().to_string());
                }
            },
        };
        Ok(BudgetTurn { ledger, open, audit })
    }

    fn ledger(&self) -> MutexGuard<'a, Option<Ledger>> {
        // Ledger methods never leave it half changed, so a poisoned mutex is still good to use.
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn settle(&mut self, tokens: u64, seconds: u64) {
        if std::mem::take(&mut self.open) {
            if let Some(led) = self.ledger().as_mut() {
                if let Ok(Some(_)) = led.settle(ROOT, tokens, seconds) {
                    (self.audit)("budget", "reached");
                }
            }
        }
    }

    /// Runs the turn. `call.locks` are released when it ends, whatever the outcome; then the budget turn is settled
    /// when the gateway answered at least one step (or the person pressed Stop), else given back.
    pub fn run(
        mut self,
        call: TurnCall,
        step: &mut StepFn,
        on_event: &mut dyn FnMut(AgentEvent) -> bool,
    ) -> Result<TurnEnd, NetError> {
        let started = std::time::Instant::now();
        let audit = self.audit;
        let (mut tokens, mut answered) = (0u64, false);
        let result = {
            // Counts every step: each one sends the whole conversation again plus the tool results so far, and a
            // step may answer with tool calls only (no text), which is still an answer that was paid for.
            let mut counted = |msgs: &[Value], on: &mut dyn FnMut(&str) -> bool| {
                let mut out = 0u64;
                let r = step(msgs, &mut |t| {
                    out = out.saturating_add(t.chars().count() as u64);
                    on(t)
                });
                if let Ok((_, calls)) = &r {
                    let args: usize = calls.iter().map(|c| c.arguments.chars().count()).sum();
                    out = out.saturating_add(args as u64);
                }
                if r.is_ok() || out > 0 || matches!(r, Err(NetError::Stopped)) {
                    answered = true;
                    tokens = tokens.saturating_add(request_tokens(msgs)).saturating_add(out.div_ceil(4));
                }
                r
            };
            let locks = call.locks;
            let mut guard = |rel: &str| match locks.claim(rel) {
                WriteClaim::Granted => Ok(()),
                WriteClaim::Held(by) => {
                    audit("agent-lock", "write_refused");
                    Err(format!(
                        "another agent ({}) is working on this file, so no change was proposed; work on something else \
                         or tell the user",
                        names(&by)
                    ))
                }
                WriteClaim::Unavailable => {
                    audit("agent-lock", "unavailable");
                    Ok(())
                }
            };
            let seams = Seams { runner: call.runner, extra: call.extra, guard: Some(&mut guard) };
            agent::run_turn_seams(call.ws, call.pending, call.history, &mut counted, seams, on_event)
        };
        call.locks.release();
        if answered || matches!(result, Err(NetError::Stopped)) {
            self.settle(tokens, started.elapsed().as_secs());
        }
        result // dropping `self` gives a turn that was not settled back
    }
}

impl Drop for BudgetTurn<'_> {
    fn drop(&mut self) {
        if std::mem::take(&mut self.open) {
            if let Some(led) = self.ledger().as_mut() {
                let _ = led.release(ROOT);
            }
        }
    }
}

/// Writes one reviewed change to disk while holding its path lock, then releases the lock. The person already pressed
/// Accept; this is the only moment an agent's change reaches the folder.
///
/// * `locks` -- under a holder id of its own (not the running turn's), so the release never frees a turn's leases.
///
/// Returns the new version, or the message for the person. Security: `Pending::accept` keeps its deny list, confinement
/// and version check (CWE-22, CWE-367).
pub fn accept_change(
    ws: &Workspace,
    pending: &mut Pending,
    rel: &str,
    locks: &TurnLocks,
    audit: AuditFn,
) -> Result<String, String> {
    if !pending.files.contains_key(rel) {
        return Err(WsError::NotFound.message().to_string());
    }
    match locks.claim(rel) {
        WriteClaim::Granted => {}
        WriteClaim::Held(by) => {
            audit("agent-lock", "write_refused");
            return Err(format!(
                "another agent ({}) is working on this file; wait for it, or unlock the file in Agent workspace, Path \
                 locks, then accept again",
                names(&by)
            ));
        }
        WriteClaim::Unavailable => audit("agent-lock", "unavailable"),
    }
    let r = pending.accept(ws, rel);
    locks.release();
    match r {
        Ok(v) => Ok(v),
        Err(WsError::Conflict) => {
            Err("the file changed on disk after the assistant read it; reject this change and ask again".into())
        }
        Err(e) => Err(e.message().to_string()),
    }
}
