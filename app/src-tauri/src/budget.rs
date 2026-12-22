//! budget.rs -- the shell's task budget for Agent chat turns (plan SHP-14, docs/features/task-budgets.md).
//!
//! Purpose: the person gives the Agent chat task a budget of turns, tokens and/or seconds. The window keeps ONE ledger
//! (p2p_ide_core::budgets::Ledger, the root "root"); `agent::agent_send` runs each turn through
//! p2p_ide_core::agent_turn::BudgetTurn, which RESERVES a turn before it is dispatched, RELEASES it when the gateway
//! refuses the turn before any answer, and SETTLES it with the turn's tokens and seconds afterwards. When a limit is reached the ledger pauses; only the person can extend it or resume it here.
//! A new folder starts with no budget (main.rs `pick_folder`).
//!
//! Token figures are an ESTIMATE (`p2p_ide_core::context::estimate`, about 4 characters per token over everything
//! sent in each model step and the answer text and tool calls received): gateways do not report usage to this client yet. Seconds are wall-clock time
//! of the turn, including time spent waiting on the person's approval cards.
//!
//! Trust boundaries: limits and extensions come from the webview (the person's UI); they are range-checked here
//! (CWE-20). Agents never reach these commands: no agent tool maps to them (NIST AC-6).
//!
//! Security controls: CWE-400/CWE-770 (the turn is refused BEFORE dispatch when a limit is reached), CWE-190
//! (saturating arithmetic in the core), NIST AC-3/AC-6 (`Actor::Person` for extend and resume, passed only from these
//! person commands), fixed-word audit lines (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, serde, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::budgets::{Actor, Axis, Ledger, Limits, Spent, State as LedgerState};
use serde::Serialize;
use std::sync::atomic::Ordering;
use tauri::State;

/// Upper bounds for one limit or one extension (CWE-20): 10 000 turns, 1e9 tokens, 7 days.
const MAX_TURNS: u64 = 10_000;
const MAX_TOKENS: u64 = 1_000_000_000;
const MAX_SECONDS: u64 = 7 * 24 * 3600;

/// The budget as the webview shows it (`set` false: no budget, nothing is counted).
#[derive(Serialize)]
pub struct BudgetView {
    set: bool,
    limits: Limits,
    spent: Spent,
    left: Limits,
    paused: bool,
    paused_by: Option<Axis>,
}

fn view(l: &Option<Ledger>) -> BudgetView {
    match l {
        None => BudgetView {
            set: false,
            limits: Limits::default(),
            spent: Spent::default(),
            left: Limits::default(),
            paused: false,
            paused_by: None,
        },
        Some(l) => BudgetView {
            set: true,
            limits: l.limits,
            spent: l.spent,
            left: l.left(),
            paused: l.state == LedgerState::Paused,
            paused_by: l.paused_by,
        },
    }
}

/// Checks limits from the webview: each given value 1..=max (CWE-20). Returns them as core limits.
fn checked(turns: Option<u64>, tokens: Option<u64>, seconds: Option<u64>) -> Result<Limits, String> {
    let ok = |v: Option<u64>, max: u64| v.is_none_or(|x| (1..=max).contains(&x));
    if !ok(turns, MAX_TURNS) || !ok(tokens, MAX_TOKENS) || !ok(seconds, MAX_SECONDS) {
        return Err("use whole numbers: up to 10000 turns, 1000000000 tokens, 604800 seconds".into());
    }
    Ok(Limits { turns, tokens, seconds })
}

fn ledger<'a>(state: &'a State<AppState>) -> Result<std::sync::MutexGuard<'a, Option<Ledger>>, String> {
    state.budget.lock().map_err(|_| "internal error".to_string())
}

/// The current budget.
#[tauri::command]
pub fn budget_get(state: State<AppState>) -> Result<BudgetView, String> {
    let l = ledger(&state)?;
    Ok(view(&l))
}

/// Starts a new budget for the chat task (person only). All three empty clears the budget. Refused while an answer is
/// coming in, so a running turn's reservation is never lost.
#[tauri::command]
pub fn budget_set(
    state: State<AppState>,
    turns: Option<u64>,
    tokens: Option<u64>,
    seconds: Option<u64>,
) -> Result<BudgetView, String> {
    let limits = checked(turns, tokens, seconds)?;
    // SECURITY: the ledger is locked BEFORE the busy check. `agent_send` sets the flag before it reserves, so a turn
    // that starts now either shows as busy here or reserves in the new ledger; its reservation is never lost (CWE-367).
    let mut l = ledger(&state)?;
    if state.chat_busy.load(Ordering::SeqCst) {
        return Err("wait for the answer to finish, then change the budget".into());
    }
    *l = if limits == Limits::default() { None } else { Some(Ledger::new(limits)) };
    audit("budget", if l.is_some() { "set" } else { "cleared" });
    Ok(view(&l))
}

/// Adds to the limits (person only; an unlimited axis stays unlimited). Does not resume by itself.
///
/// Security: `Actor::Person` -- only this person command raises limits; agents cannot (NIST AC-6).
#[tauri::command]
pub fn budget_extend(
    state: State<AppState>,
    turns: Option<u64>,
    tokens: Option<u64>,
    seconds: Option<u64>,
) -> Result<BudgetView, String> {
    let more = checked(turns, tokens, seconds)?;
    let mut l = ledger(&state)?;
    let led = l.as_mut().ok_or_else(|| "set a budget first".to_string())?;
    led.extend(Actor::Person, more).map_err(|e| e.message().to_string())?;
    audit("budget", "extended");
    Ok(view(&l))
}

/// Resumes a paused budget (person only); refused while a limit is still reached.
#[tauri::command]
pub fn budget_resume(state: State<AppState>) -> Result<BudgetView, String> {
    let mut l = ledger(&state)?;
    let led = l.as_mut().ok_or_else(|| "set a budget first".to_string())?;
    led.resume(Actor::Person).map_err(|e| e.message().to_string())?;
    audit("budget", "resumed");
    Ok(view(&l))
}

/// Pauses the budget: no further turn is dispatched until the person resumes.
#[tauri::command]
pub fn budget_pause(state: State<AppState>) -> Result<BudgetView, String> {
    let mut l = ledger(&state)?;
    let led = l.as_mut().ok_or_else(|| "set a budget first".to_string())?;
    led.pause();
    audit("budget", "paused");
    Ok(view(&l))
}
