//! ade_spec.rs -- spec-change cards of the Agent workspace board (roadmap OMS-I4, docs/features/ade-board.md).
//!
//! Purpose: a card for one change to what the program should do: a proposal, tasks, the change to the specification and
//! numbered decisions. When it is over, the person archives it as `built` or as `superseded` by another card. An
//! archived card never changes again, so it stays the record of what was decided and why. The card is an ordinary board
//! item of kind `spec` with this record beside it; `ade.rs` calls [`apply`] for the `spec...` actions.
//!
//! Inputs: an action name and a JSON payload (untrusted; from the webview or a model's reply) and the actor the caller
//! decided. Outputs: the changed record. Trust boundary: caller -> this module; no disk, no network.
//!
//! Security controls: only the person archives a card (NIST AC-3, CWE-862); `built` needs every task ticked and the
//! same evidence as any card that is done (NIST SA-11); decisions can be added but not changed, and carry who made them
//! (NIST AU-10); every text and list is capped and checked by `ade::text` (CWE-20, CWE-117, CWE-770).
//! Dependencies: serde, serde_json, `ade` of this crate. The idea of such a change folder follows omasheet's `openspec`
//! practice (MIT; credited in CREDITS.md). Ideas only, no code copied.

use crate::ade::{closed, id_field, person_only, text, Actor, AdeError, Board, MAX_BODY, MAX_TITLE, R};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Most tasks and decisions of one card (CWE-770).
pub const MAX_TASKS: usize = 100;
pub const MAX_DECISIONS: usize = 100;
/// Longest decision, in characters.
pub const MAX_DECISION: usize = 2_000;
/// Who a decision can be by. `imported` came in a file: never the person, whatever the file says (CWE-345).
const AUTHORS: [&str; 3] = ["person", "model", "imported"];
/// Schema tag of a card inside a Develop export.
pub const WIRE_SCHEMA: &str = "ade-spec/v1";
/// The ends of a card.
pub const OUTCOMES: [&str; 2] = ["built", "superseded"];

/// One task of a card.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub text: String,
    pub done: bool,
}

/// One decision. Its number is its place in the list, from 1; it is never changed or removed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub n: u32,
    pub text: String,
    pub by: String,
    pub at: i64,
}

/// The record beside a board item of kind `spec`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// What should change and why.
    pub proposal: String,
    /// The change to the specification itself: what is added, changed and removed.
    pub delta: String,
    pub tasks: Vec<Task>,
    pub decisions: Vec<Decision>,
    /// Empty while the card is open, else one of [`OUTCOMES`].
    pub outcome: String,
    /// The board item that replaced this one, when the outcome is `superseded` and there is one.
    pub superseded_by: Option<String>,
}

/// Checks a record from a file or an import with the rules of the actions.
pub fn validate(s: &Spec) -> R<()> {
    let field = |t: &str, max: usize, required: bool| text(&json!({"t": t}), "t", max, false, required).map(|_| ());
    if s.tasks.len() > MAX_TASKS
        || s.decisions.len() > MAX_DECISIONS
        || !(s.outcome.is_empty() || OUTCOMES.contains(&s.outcome.as_str()))
        || s.superseded_by.as_ref().is_some_and(|i| !crate::store::id_ok(i) || s.outcome != "superseded")
        || s.decisions.iter().enumerate().any(|(i, d)| d.n as usize != i + 1 || !AUTHORS.contains(&&*d.by))
    {
        return Err(AdeError::BadInput);
    }
    field(&s.proposal, MAX_BODY, false)?;
    field(&s.delta, MAX_BODY, false)?;
    s.tasks.iter().try_for_each(|t| field(&t.text, MAX_TITLE, true))?;
    s.decisions.iter().try_for_each(|d| field(&d.text, MAX_DECISION, true))
}

/// The open record of item `id`. An archived card is refused, for everybody.
fn open<'a>(b: &'a mut Board, id: &str) -> R<&'a mut Spec> {
    let it = b.items.iter_mut().find(|i| i.id == id).ok_or(AdeError::NotFound)?;
    let s = it.spec.as_mut().ok_or(AdeError::BadInput)?;
    if s.outcome.is_empty() {
        Ok(s)
    } else {
        Err(AdeError::Archived)
    }
}

/// Applies one `spec...` action in memory.
///
/// `specSet {id, proposal?, delta?}`, `specTaskAdd {id, text}`, `specTaskSet {id, n, done}` (n from 1),
/// `specDecide {id, text}`, `specArchive {id, outcome, by?}` (person; `by` is the card that replaces it).
///
/// * `evidence` -- whether the checks passed and the linked files are clean for the item, as `itemMove` needs it.
pub fn apply(b: &mut Board, actor: Actor, action: &str, p: &Value, now: i64, evidence: R<()>) -> R<Value> {
    let id = id_field(p, "id")?;
    match action {
        "specSet" => {
            let get = |key: &str| p.get(key).map(|_| text(p, key, MAX_BODY, false, false)).transpose();
            let (proposal, delta) = (get("proposal")?, get("delta")?);
            let s = open(b, &id)?;
            s.proposal = proposal.unwrap_or_else(|| s.proposal.clone());
            s.delta = delta.unwrap_or_else(|| s.delta.clone());
        }
        "specTaskAdd" => {
            let t = Task { text: text(p, "text", MAX_TITLE, true, true)?, done: false };
            let s = open(b, &id)?;
            if s.tasks.len() >= MAX_TASKS {
                return Err(AdeError::Full);
            }
            s.tasks.push(t);
        }
        "specTaskSet" => {
            let n = p.get("n").and_then(Value::as_u64).ok_or(AdeError::BadInput)? as usize;
            let done = p.get("done").and_then(Value::as_bool).ok_or(AdeError::BadInput)?;
            let s = open(b, &id)?;
            s.tasks.get_mut(n.wrapping_sub(1)).ok_or(AdeError::NotFound)?.done = done;
        }
        "specDecide" => {
            let text = text(p, "text", MAX_DECISION, false, true)?;
            let s = open(b, &id)?;
            if s.decisions.len() >= MAX_DECISIONS {
                return Err(AdeError::Full);
            }
            let n = s.decisions.len() as u32 + 1;
            s.decisions.push(Decision { n, text, by: actor.as_str().into(), at: now });
            return Ok(json!({"id": id, "n": n}));
        }
        "specArchive" => {
            person_only(actor)?;
            let outcome = closed(p, "outcome", &OUTCOMES)?;
            let by = p.get("by").filter(|v| !v.is_null()).map(|_| id_field(p, "by")).transpose()?;
            if let Some(by) = &by {
                // Only another card on this board can replace it.
                if outcome != "superseded" || *by == id || !b.items.iter().any(|i| i.id == *by && i.spec.is_some()) {
                    return Err(AdeError::BadInput);
                }
            }
            let s = open(b, &id)?;
            if outcome == "built" {
                // SECURITY: "built" is a claim others rely on, so it needs the evidence (NIST SA-11).
                if s.tasks.iter().any(|t| !t.done) {
                    return Err(AdeError::OpenTasks);
                }
                evidence?;
            }
            s.outcome = outcome;
            s.superseded_by = by;
            if let Some(i) = b.items.iter_mut().find(|i| i.id == id) {
                i.state = "done".into();
            }
        }
        _ => return Err(AdeError::BadInput),
    }
    Ok(json!({"id": id}))
}

impl Spec {
    /// An ended card is a record and never changes again, also not by an import.
    pub fn archived(&self) -> bool {
        !self.outcome.is_empty()
    }
}

/// The card inside a Develop export, next to the text that Develop shows. `body` is the board item's own text.
pub fn to_wire(s: &Spec, body: &str) -> Value {
    json!({"schema": WIRE_SCHEMA, "body": body, "record": s})
}

/// Reads what [`to_wire`] wrote: the card and the item's own text.
///
/// Security: the same limits as a typed card (CWE-20, CWE-770). A decision that the file calls the person's becomes
/// `imported`: a file cannot speak for the person (CWE-345, OWASP LLM01).
pub fn from_wire(v: &Value) -> R<(Spec, String)> {
    let mut s: Spec = serde_json::from_value(v["record"].clone()).map_err(|_| AdeError::BadInput)?;
    validate(&s)?;
    for d in s.decisions.iter_mut().filter(|d| d.by == "person") {
        d.by = "imported".into();
    }
    let body = v["body"].as_str().unwrap_or_default();
    if body.chars().count() > MAX_BODY {
        return Err(AdeError::BadInput);
    }
    Ok((s, body.into()))
}

/// The card as readable text, for programs that know no spec cards (NEXUS Develop shows it as the item's detail).
pub fn as_text(s: &Spec) -> String {
    let mut out = format!("## Proposal\n{}\n\n## Change to the specification\n{}\n\n## Tasks\n", s.proposal, s.delta);
    for t in &s.tasks {
        out.push_str(&format!("- [{}] {}\n", if t.done { "x" } else { " " }, t.text));
    }
    out.push_str("\n## Decisions\n");
    for d in &s.decisions {
        out.push_str(&format!("{}. {} ({})\n", d.n, d.text, d.by));
    }
    if !s.outcome.is_empty() {
        out.push_str(&format!("\nArchived as {}.\n", s.outcome));
    }
    out
}
