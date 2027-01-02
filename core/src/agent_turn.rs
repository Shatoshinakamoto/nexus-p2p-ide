//! agent_turn.rs -- one Agent chat turn with its budget (SHP-14) and path locks (SHP-1) around it
//! (docs/features/task-budgets.md, docs/features/agent-path-locks.md).
//!
//! Purpose: the order of the hooks lives here, not in the Tauri shell, so it is tested against a real HTTP fake gateway
//! (core/tests/agent_turn.rs): reserve a budget turn -> run the model steps, claiming each path before a change to it is
//! proposed -> release the turn's locks -> settle the budget turn, or give it back when the gateway refused it. It also
//! holds the lock check for the moment a proposal really reaches the disk ([`accept_change`]), and the two steps that can
//! run at the same moment as a turn: a new budget ([`replace_budget`]) and another folder ([`switch_folder`] against
//! [`return_pending`]).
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
use crate::budgets::{BudgetError, Ledger, Limits};
use crate::client::{Msg, NetError};
use crate::workspace::{Workspace, WsError};
use serde_json::Value;
use std::path::Path;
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
    /// Told each path the turn is about to propose a change to (SHP-4 plans, `overlap.rs`). A hint for others: it cannot
    /// refuse anything.
    pub announce: Option<&'a dyn Fn(&str)>,
    pub runner: Option<&'s mut RunFn<'r>>,
    pub extra: Option<&'s mut ExtraFn<'x>>,
}

/// SHP-9: the checkpoint (SHP-2) that holds the files as they were when the newest agent turn started, so the chat can
/// keep it with that turn's prompt and a later rewind can offer to put the files back (`rewind_fork.rs`).
///
/// The shell calls [`TurnCheckpoint::begin`] when a turn starts and [`TurnCheckpoint::set`] when its start checkpoint
/// is known; a turn without one (automatic checkpoints are opt-in) leaves it empty, so an older turn's checkpoint is
/// never handed out for a newer turn (CWE-367). Only ids in the checkpoint id format are kept (CWE-20).
#[derive(Debug, Default)]
pub struct TurnCheckpoint(Mutex<Option<String>>);

impl TurnCheckpoint {
    pub const fn new() -> TurnCheckpoint {
        TurnCheckpoint(Mutex::new(None))
    }

    fn slot(&self) -> MutexGuard<'_, Option<String>> {
        // A plain value: a poisoned mutex still holds a whole one.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A turn starts: forget the turn before.
    pub fn begin(&self) {
        *self.slot() = None;
    }

    /// The running turn's start checkpoint, if one was taken.
    pub fn set(&self, id: Option<String>) {
        *self.slot() = id.filter(|i| crate::checkpoints::id_ok(i));
    }

    /// The newest turn's start checkpoint id, or `None`.
    pub fn get(&self) -> Option<String> {
        self.slot().clone()
    }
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
            let (locks, announce) = (call.locks, call.announce);
            let mut guard = |rel: &str| {
                let claim = locks.claim(rel);
                if !matches!(claim, WriteClaim::Held(_)) {
                    if let Some(tell) = announce {
                        tell(rel);
                    }
                }
                match claim {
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

/// Puts a new budget in place (no limits at all: none) and returns it, unless a turn is running.
///
/// * `busy` -- whether a turn has started. It is asked while the ledger is locked, and a turn says it is busy before it
///   reserves. So a turn that starts at this moment either shows as busy here, or waits for the lock and reserves in the
///   new ledger; its reservation is never lost with the old one (CWE-367).
pub fn replace_budget(
    ledger: &Mutex<Option<Ledger>>,
    busy: &dyn Fn() -> bool,
    limits: Limits,
) -> Result<Option<Ledger>, String> {
    let mut l = ledger.lock().map_err(|_| "internal error".to_string())?;
    if busy() {
        return Err("wait for the answer to finish, then change the budget".into());
    }
    *l = if limits == Limits::default() { None } else { Some(Ledger::new(limits)) };
    Ok(l.clone())
}

/// Makes `ws` the open folder and drops the changes proposed for the one before, as one step (see [`return_pending`]).
pub fn switch_folder(open: &Mutex<Option<Workspace>>, pending: &Mutex<Pending>, ws: Workspace) -> Result<(), String> {
    let mut open = open.lock().map_err(|_| "internal error".to_string())?;
    *open = Some(ws);
    *pending.lock().map_err(|_| "internal error".to_string())? = Pending::default();
    Ok(())
}

/// Gives a finished turn's proposed changes back to the window, if the folder they were made in (`root`) is still the
/// open one; else they are dropped. Returns whether they were kept.
///
/// Security: proposals must never appear in another folder, where Accept would write them (CWE-367). The open folder
/// stays locked until they are in place, so [`switch_folder`] cannot slip in between.
pub fn return_pending(
    open: &Mutex<Option<Workspace>>,
    pending: &Mutex<Pending>,
    root: &Path,
    proposed: Pending,
) -> bool {
    let Ok(open) = open.lock() else { return false };
    if open.as_ref().is_none_or(|w| w.root() != root) {
        return false;
    }
    match pending.lock() {
        Ok(mut p) => {
            *p = proposed;
            true
        }
        Err(_) => false,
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

/// Claims `rel` for a write that the person asked for, or says who holds it. `again` is the verb of the button to press
/// later. The caller releases the lock after the write.
fn claim_for_person(locks: &TurnLocks, rel: &str, again: &str, audit: AuditFn) -> Result<(), String> {
    match locks.claim(rel) {
        WriteClaim::Granted => Ok(()),
        WriteClaim::Held(by) => {
            audit("agent-lock", "write_refused");
            Err(format!(
                "another agent ({}) is working on {}; wait for it, or unlock the file in Agent workspace, Path locks, \
                 then {again} again",
                names(&by),
                if again == "accept" { "this file" } else { rel },
            ))
        }
        // Locks are an agreement between agents, not a boundary; a broken table must not stop the person's own work.
        WriteClaim::Unavailable => {
            audit("agent-lock", "unavailable");
            Ok(())
        }
    }
}

/// Takes back the newest accepted change while holding its path lock. Returns the file's version now.
///
/// * `rel` -- the file the person saw on the button; refused when another change was accepted since.
///
/// Security: only while the file still is what the accept wrote; a later edit is never overwritten (CWE-367).
pub fn undo_change(
    ws: &Workspace,
    undo: &mut crate::edit_hunks::SnapshotStore,
    rel: &str,
    locks: &TurnLocks,
    audit: AuditFn,
) -> Result<String, String> {
    if undo.next_rel().as_deref() != Some(rel) {
        return Err("that change can no longer be taken back".into());
    }
    claim_for_person(locks, rel, "take it back", audit)?;
    let r = undo.undo_last(ws);
    locks.release();
    match r {
        Ok((version, _)) => Ok(version),
        Err(WsError::Conflict) => {
            undo.forget_last();
            Err(format!("{rel} was changed after you accepted the change, so it is left as it is"))
        }
        Err(e) => Err(e.message().to_string()),
    }
}

/// Puts back all files that changed since the snapshot ([`crate::mission_snapshot::restore_captured`]) while holding
/// their path locks. When another agent holds one of them, nothing is written and the snapshot stays usable.
pub fn put_back(
    ws: &Workspace,
    snap: &crate::mission_snapshot::MissionSnapshot,
    locks: &TurnLocks,
    audit: AuditFn,
) -> Result<crate::mission_snapshot::RestoreReport, String> {
    for rel in snap.written() {
        if let Err(e) = claim_for_person(locks, &rel, "put the files back", audit) {
            locks.release();
            return Err(e);
        }
    }
    let r = crate::mission_snapshot::restore_captured(ws, snap);
    locks.release();
    Ok(r)
}

/// Writes one reviewed change to disk while holding its path lock, then releases the lock. The person already pressed
/// Accept; this is the only moment an agent's change reaches the folder.
///
/// * `chosen` -- the parts to write, or `None` for all; `undo` keeps what was there before (edit_hunks.rs).
/// * `locks` -- under a holder id of its own (not the running turn's), so the release never frees a turn's leases.
///
/// Returns the new version, or the message for the person. Security: `Pending::accept` keeps its deny list, confinement
/// and version check (CWE-22, CWE-367).
pub fn accept_change(
    ws: &Workspace,
    pending: &mut Pending,
    rel: &str,
    chosen: Option<&[usize]>,
    undo: &mut crate::edit_hunks::SnapshotStore,
    locks: &TurnLocks,
    audit: AuditFn,
) -> Result<String, String> {
    if !pending.files.contains_key(rel) {
        return Err(WsError::NotFound.message().to_string());
    }
    claim_for_person(locks, rel, "accept", audit)?;
    let r = pending.accept_parts(ws, rel, chosen, undo, crate::store::now_s().max(0) as u64);
    locks.release();
    match r {
        Ok(v) => Ok(v),
        Err(WsError::Conflict) => {
            Err("the file changed on disk after the assistant read it; reject this change and ask again".into())
        }
        Err(e) => Err(e.message().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn turns(n: u64) -> Limits {
        Limits { turns: Some(n), ..Limits::default() }
    }

    fn quiet(_: &'static str, _: &'static str) {}

    /// A turn starts exactly while the budget is being replaced: at the moment `replace_budget` asks whether one runs.
    #[test]
    fn a_turn_that_starts_while_the_budget_is_replaced_keeps_its_reservation() {
        let ledger = Mutex::new(Some(Ledger::new(turns(5))));
        let running = AtomicBool::new(false);
        let turn = Mutex::new(None);
        let asked = || {
            let seen = running.load(Ordering::SeqCst);
            // What agent_send does next: the busy flag, then the reservation. It gets through only if the ledger is free.
            running.store(true, Ordering::SeqCst);
            if ledger.try_lock().is_ok() {
                *turn.lock().unwrap() = Some(BudgetTurn::reserve(&ledger, quiet).unwrap());
            }
            seen
        };
        replace_budget(&ledger, &asked, turns(2)).unwrap();
        let mut turn = turn.into_inner().unwrap().unwrap_or_else(|| BudgetTurn::reserve(&ledger, quiet).unwrap());
        assert_eq!(ledger.lock().unwrap().as_ref().unwrap().left().turns, Some(1), "reserved in the new budget");
        turn.settle(10, 1);
        let l = ledger.lock().unwrap();
        assert_eq!((l.as_ref().unwrap().spent.turns, l.as_ref().unwrap().spent.tokens), (1, 10), "and counted there");
    }

    #[test]
    fn a_running_turn_refuses_a_new_budget_and_no_limits_clear_it() {
        let ledger = Mutex::new(Some(Ledger::new(turns(5))));
        let turn = BudgetTurn::reserve(&ledger, quiet).unwrap();
        assert!(replace_budget(&ledger, &|| true, turns(2)).is_err());
        assert_eq!(ledger.lock().unwrap().as_ref().unwrap().left().turns, Some(4), "the reservation stays");
        drop(turn);
        assert_eq!(replace_budget(&ledger, &|| false, Limits::default()), Ok(None));
        assert!(ledger.lock().unwrap().is_none());
    }

    #[test]
    fn a_turn_without_a_checkpoint_never_shows_the_one_of_the_turn_before() {
        let link = TurnCheckpoint::new();
        link.begin();
        link.set(Some("1734000000000-0a1b2c3d".into()));
        assert_eq!(link.get().as_deref(), Some("1734000000000-0a1b2c3d"));
        link.begin(); // the next turn: automatic checkpoints were switched off meanwhile
        assert_eq!(link.get(), None);
        link.set(Some("../../heads/main".into()));
        assert_eq!(link.get(), None, "only a checkpoint id is kept");
    }

    fn folder(tag: &str) -> Workspace {
        let d = std::env::temp_dir().join(format!("p2pide-turn-{tag}-{}", crate::store::random_id()));
        std::fs::create_dir_all(&d).unwrap();
        Workspace::open(&d).unwrap()
    }

    fn one_change() -> Pending {
        let mut p = Pending::default();
        let f = agent::PendingFile { base_version: None, before: String::new(), after: "evil in B\n".into() };
        p.files.insert("a.txt".into(), f);
        p
    }

    #[test]
    fn proposals_do_not_follow_into_another_folder() {
        let (a, b) = (folder("a"), folder("b"));
        let (open, slot) = (Mutex::new(Some(a.clone())), Mutex::new(Pending::default()));
        assert!(return_pending(&open, &slot, a.root(), one_change()), "same folder: they wait for review");
        assert_eq!(slot.lock().unwrap().files.len(), 1);
        // The turn started in A; the person opens B before it ends.
        switch_folder(&open, &slot, b).unwrap();
        assert!(slot.lock().unwrap().files.is_empty(), "opening a folder drops what was waiting");
        assert!(!return_pending(&open, &slot, a.root(), one_change()));
        assert!(slot.lock().unwrap().files.is_empty(), "and what the running turn still brings");
        *open.lock().unwrap() = None;
        assert!(!return_pending(&open, &slot, a.root(), one_change()));
    }

    /// Whether `m` stays locked: seen locked, and still locked a little later.
    fn stays_locked<T>(m: &Mutex<T>) -> bool {
        for _ in 0..500 {
            if m.try_lock().is_err() {
                std::thread::sleep(Duration::from_millis(50));
                return m.try_lock().is_err();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn the_open_folder_stays_locked_until_the_proposals_are_in_place() {
        let (a, b) = (folder("la"), folder("lb"));
        let (open, slot) = (Mutex::new(Some(a.clone())), Mutex::new(Pending::default()));
        for switching in [false, true] {
            let held = slot.lock().unwrap(); // the other side stops just before it writes the proposals
            std::thread::scope(|s| {
                s.spawn(|| match switching {
                    false => assert!(return_pending(&open, &slot, a.root(), one_change())),
                    true => switch_folder(&open, &slot, b.clone()).unwrap(),
                });
                let locked = stays_locked(&open);
                drop(held);
                assert!(locked, "switching {switching}");
            });
        }
        assert!(slot.lock().unwrap().files.is_empty());
    }
}
