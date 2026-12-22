//! budgets.rs -- task budgets with one root ledger for agent runs (roadmap SHP-14,
//! docs/roadmap/SHEPRD-CONCEPTS-PLAN.md; docs/features/task-budgets.md).
//!
//! Purpose: a person gives an agent task a budget of turns, tokens and/or seconds. Before each prompt is sent, one turn
//! is RESERVED; if delivery is refused the reservation is returned, so a refused send never costs a turn. When a limit
//! is reached the task pauses and asks the person to extend it or stop. Child agents started by the task do not get a
//! budget of their own: they draw from the root's one ledger, so delegation cannot multiply the spend. Idea credited to
//! Sheprd's budgets (Apache-2.0, behaviour read from its docs, no code copied; CREDITS.md).
//!
//! Inputs and trust boundaries: limits and extensions come from the person (the shell checks the caller is the person,
//! not an agent tool); usage figures come from the model client (token counts) and the clock. Agents can only spend.
//!
//! Security controls: CWE-400/CWE-770 (hard caps on agent resource use, checked BEFORE dispatch), CWE-190 (saturating
//! arithmetic everywhere), NIST AC-3/AC-6 (only `Actor::Person` may extend or resume; agents cannot raise their own
//! limits), CWE-20 (child ids allow-listed, depth and count capped).
//!
//! Dependencies: std, serde -- already in this crate.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Deepest chain of delegated child agents.
pub const MAX_DEPTH: u32 = 4;
/// Most child agents under one root.
pub const MAX_CHILDREN: usize = 64;

/// Who is calling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Person,
    Agent,
}

/// Limits; `None` means unlimited on that axis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub turns: Option<u64>,
    pub tokens: Option<u64>,
    pub seconds: Option<u64>,
}

/// What has been spent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spent {
    pub turns: u64,
    pub tokens: u64,
    pub seconds: u64,
}

/// Which limit was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Axis {
    Turns,
    Tokens,
    Seconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    /// Stopped by a limit or by the person; only the person resumes.
    Paused,
}

/// Why a call was refused (fixed messages, CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetError {
    /// A limit is reached; the task is paused.
    Exhausted(Axis),
    Paused,
    /// Only the person may do this.
    PersonOnly,
    /// A reservation is already open for this agent.
    AlreadyReserved,
    NoReservation,
    BadChild,
    TooDeep,
    TooManyChildren,
}

impl BudgetError {
    pub fn message(&self) -> &'static str {
        match self {
            BudgetError::Exhausted(Axis::Turns) => "The task used all its turns. Extend the budget or stop.",
            BudgetError::Exhausted(Axis::Tokens) => "The task used all its tokens. Extend the budget or stop.",
            BudgetError::Exhausted(Axis::Seconds) => "The task used all its time. Extend the budget or stop.",
            BudgetError::Paused => "The task is paused.",
            BudgetError::PersonOnly => "Only you can change a budget.",
            BudgetError::AlreadyReserved => "That agent already has a turn waiting.",
            BudgetError::NoReservation => "That agent has no turn waiting.",
            BudgetError::BadChild => "That agent is not part of this task.",
            BudgetError::TooDeep => "Agents cannot start helpers this deep.",
            BudgetError::TooManyChildren => "This task has too many helper agents.",
        }
    }
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

/// The one ledger of a root task. Child agents are entries in `agents`; they all spend from `spent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub limits: Limits,
    pub spent: Spent,
    pub state: State,
    /// agent id -> (parent id, depth). The root is "root" at depth 0.
    agents: BTreeMap<String, (String, u32)>,
    /// Agents with a reserved, not yet settled turn.
    reserved: Vec<String>,
    /// Which limit paused the task, if any.
    pub paused_by: Option<Axis>,
}

impl Ledger {
    pub fn new(limits: Limits) -> Ledger {
        let mut agents = BTreeMap::new();
        agents.insert("root".to_string(), (String::new(), 0));
        Ledger { limits, spent: Spent::default(), state: State::Running, agents, reserved: Vec::new(), paused_by: None }
    }

    /// Registers a delegated child agent of `parent`. It gets no budget of its own: it spends from this ledger.
    ///
    /// Security: depth and count are capped so an agent cannot fan out without bound (CWE-770).
    pub fn add_child(&mut self, parent: &str, child: &str) -> Result<(), BudgetError> {
        if !id_ok(child) || self.agents.contains_key(child) {
            return Err(BudgetError::BadChild);
        }
        let depth = self.agents.get(parent).ok_or(BudgetError::BadChild)?.1 + 1;
        if depth > MAX_DEPTH {
            return Err(BudgetError::TooDeep);
        }
        if self.agents.len() > MAX_CHILDREN {
            return Err(BudgetError::TooManyChildren);
        }
        self.agents.insert(child.into(), (parent.into(), depth));
        Ok(())
    }

    /// The first limit that `spent` (plus open reservations) has reached.
    fn reached(&self) -> Option<Axis> {
        let turns = self.spent.turns.saturating_add(self.reserved.len() as u64);
        let l = self.limits;
        if l.turns.is_some_and(|m| turns >= m) {
            Some(Axis::Turns)
        } else if l.tokens.is_some_and(|m| self.spent.tokens >= m) {
            Some(Axis::Tokens)
        } else if l.seconds.is_some_and(|m| self.spent.seconds >= m) {
            Some(Axis::Seconds)
        } else {
            None
        }
    }

    fn pause_for(&mut self, axis: Axis) -> BudgetError {
        self.state = State::Paused;
        self.paused_by = Some(axis);
        BudgetError::Exhausted(axis)
    }

    /// Reserves one turn for `agent` BEFORE its prompt is dispatched. Refused (and the task paused) when a limit is
    /// already reached, so no prompt is sent over budget (CWE-400).
    pub fn reserve(&mut self, agent: &str) -> Result<(), BudgetError> {
        if !self.agents.contains_key(agent) {
            return Err(BudgetError::BadChild);
        }
        if self.state == State::Paused {
            return Err(BudgetError::Paused);
        }
        if self.reserved.iter().any(|a| a == agent) {
            return Err(BudgetError::AlreadyReserved);
        }
        if let Some(axis) = self.reached() {
            return Err(self.pause_for(axis));
        }
        self.reserved.push(agent.into());
        Ok(())
    }

    /// Delivery was refused (agent busy, asking the person, pane closed): the reserved turn is given back.
    pub fn release(&mut self, agent: &str) -> Result<(), BudgetError> {
        let i = self.reserved.iter().position(|a| a == agent).ok_or(BudgetError::NoReservation)?;
        self.reserved.remove(i);
        Ok(())
    }

    /// The turn ran: the reservation becomes a spent turn plus its tokens and seconds. If that reaches a limit the
    /// task pauses (the turn itself is not undone). Returns the axis that paused it, if any.
    pub fn settle(&mut self, agent: &str, tokens: u64, seconds: u64) -> Result<Option<Axis>, BudgetError> {
        self.release(agent)?;
        self.spent.turns = self.spent.turns.saturating_add(1);
        self.spent.tokens = self.spent.tokens.saturating_add(tokens);
        self.spent.seconds = self.spent.seconds.saturating_add(seconds);
        let hit = self.reached();
        if let Some(axis) = hit {
            self.pause_for(axis);
        }
        Ok(hit)
    }

    /// Pauses the task (anyone may stop spending).
    pub fn pause(&mut self) {
        self.state = State::Paused;
    }

    /// Resumes the task. Person only; refused while a limit is still reached (extend first).
    pub fn resume(&mut self, by: Actor) -> Result<(), BudgetError> {
        if by != Actor::Person {
            return Err(BudgetError::PersonOnly);
        }
        if let Some(axis) = self.reached() {
            return Err(BudgetError::Exhausted(axis));
        }
        self.state = State::Running;
        self.paused_by = None;
        Ok(())
    }

    /// Adds to the limits (an unlimited axis stays unlimited). Person only (NIST AC-6: agents cannot raise their own
    /// limits). Does not resume by itself.
    pub fn extend(&mut self, by: Actor, more: Limits) -> Result<(), BudgetError> {
        if by != Actor::Person {
            return Err(BudgetError::PersonOnly);
        }
        let add = |cur: Option<u64>, m: Option<u64>| match (cur, m) {
            (Some(c), Some(m)) => Some(c.saturating_add(m)),
            (c, _) => c,
        };
        self.limits = Limits {
            turns: add(self.limits.turns, more.turns),
            tokens: add(self.limits.tokens, more.tokens),
            seconds: add(self.limits.seconds, more.seconds),
        };
        Ok(())
    }

    /// What is left on each limited axis (open reservations count as spent turns).
    pub fn left(&self) -> Limits {
        let turns = self.spent.turns.saturating_add(self.reserved.len() as u64);
        Limits {
            turns: self.limits.turns.map(|m| m.saturating_sub(turns)),
            tokens: self.limits.tokens.map(|m| m.saturating_sub(self.spent.tokens)),
            seconds: self.limits.seconds.map(|m| m.saturating_sub(self.spent.seconds)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn turns(n: u64) -> Limits {
        Limits { turns: Some(n), ..Limits::default() }
    }

    #[test]
    fn refused_delivery_costs_no_turn() {
        let mut l = Ledger::new(turns(2));
        l.reserve("root").unwrap();
        assert_eq!(l.reserve("root"), Err(BudgetError::AlreadyReserved));
        l.release("root").unwrap();
        assert_eq!(l.left().turns, Some(2));
        l.reserve("root").unwrap();
        l.settle("root", 100, 3).unwrap();
        assert_eq!(l.left().turns, Some(1));
        assert_eq!(l.release("root"), Err(BudgetError::NoReservation));
    }

    #[test]
    fn limit_pauses_before_dispatch_and_person_extends() {
        let mut l = Ledger::new(turns(1));
        l.reserve("root").unwrap();
        assert_eq!(l.settle("root", 0, 0).unwrap(), Some(Axis::Turns));
        assert_eq!(l.state, State::Paused);
        assert_eq!(l.reserve("root"), Err(BudgetError::Paused));
        assert_eq!(l.resume(Actor::Person), Err(BudgetError::Exhausted(Axis::Turns)));
        assert_eq!(l.extend(Actor::Agent, turns(5)), Err(BudgetError::PersonOnly));
        assert_eq!(l.resume(Actor::Agent), Err(BudgetError::PersonOnly));
        l.extend(Actor::Person, turns(2)).unwrap();
        assert_eq!(l.state, State::Paused, "extend does not resume by itself");
        l.resume(Actor::Person).unwrap();
        l.reserve("root").unwrap();
    }

    #[test]
    fn children_share_the_root_ledger() {
        let mut l = Ledger::new(Limits { turns: Some(3), tokens: Some(1000), seconds: None });
        l.add_child("root", "helper-1").unwrap();
        l.add_child("helper-1", "helper-1.a").unwrap();
        l.reserve("root").unwrap();
        l.reserve("helper-1").unwrap();
        l.reserve("helper-1.a").unwrap();
        // Three open reservations use the whole turn budget: a fourth agent cannot dispatch.
        l.add_child("root", "helper-2").unwrap();
        assert_eq!(l.reserve("helper-2"), Err(BudgetError::Exhausted(Axis::Turns)));
        // Tokens from any child count against the one ledger.
        let mut l = Ledger::new(Limits { tokens: Some(1000), ..Limits::default() });
        l.add_child("root", "h").unwrap();
        l.reserve("h").unwrap();
        assert_eq!(l.settle("h", 1200, 0).unwrap(), Some(Axis::Tokens));
        assert_eq!(l.reserve("root"), Err(BudgetError::Paused));
        assert_eq!(l.left().tokens, Some(0));
    }

    #[test]
    fn child_rules_and_overflow() {
        let mut l = Ledger::new(Limits::default());
        assert_eq!(l.add_child("nobody", "x"), Err(BudgetError::BadChild));
        assert_eq!(l.add_child("root", "bad id"), Err(BudgetError::BadChild));
        assert_eq!(l.add_child("root", "root"), Err(BudgetError::BadChild));
        let mut parent = "root".to_string();
        for d in 1..=MAX_DEPTH {
            let c = format!("d{d}");
            l.add_child(&parent, &c).unwrap();
            parent = c;
        }
        assert_eq!(l.add_child(&parent, "too-deep"), Err(BudgetError::TooDeep));
        for i in 0..MAX_CHILDREN {
            let _ = l.add_child("root", &format!("c{i}"));
        }
        assert_eq!(l.add_child("root", "one-more"), Err(BudgetError::TooManyChildren));
        assert_eq!(l.reserve("ghost"), Err(BudgetError::BadChild));
        // Unlimited ledgers never pause; saturating sums never overflow (CWE-190).
        l.reserve("root").unwrap();
        assert_eq!(l.settle("root", u64::MAX, u64::MAX).unwrap(), None);
        l.reserve("root").unwrap();
        l.settle("root", u64::MAX, 1).unwrap();
        assert_eq!(l.spent.tokens, u64::MAX);
        l.extend(Actor::Person, turns(9)).unwrap();
        assert_eq!(l.limits.turns, None, "unlimited stays unlimited");
    }

    #[test]
    fn seconds_limit_and_manual_pause() {
        let mut l = Ledger::new(Limits { seconds: Some(60), ..Limits::default() });
        l.reserve("root").unwrap();
        assert_eq!(l.settle("root", 0, 61).unwrap(), Some(Axis::Seconds));
        l.extend(Actor::Person, Limits { seconds: Some(60), ..Limits::default() }).unwrap();
        l.resume(Actor::Person).unwrap();
        l.pause();
        assert_eq!(l.reserve("root"), Err(BudgetError::Paused));
        assert!(BudgetError::Exhausted(Axis::Seconds).message().contains("time"));
    }
}
