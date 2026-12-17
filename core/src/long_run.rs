//! long_run -- tool-lane check before a mission (roadmap I8c) and the long-horizon run view (roadmap I8d).
//!
//! Purpose (owner goals G-13 and G-04, 2026-12-05):
//!   * I8c: an Autopilot mission runs its acceptance checks as commands in a sandbox. The P2P-AI Go gateway runs
//!     those on a node that hosts tools (ADR-037 P3: node roles `models` / `tools` / `both`, chosen by the operator's
//!     `GATEWAY_TOOL_HOST`). A client cannot ask the gateway for a different tool host, but it can SEE whether the
//!     project's copy has command tools: `GET /v1/projects/{id}/workspace/tools` lists each tool with
//!     `access` (`read` / `write` / `exec` / `net`) and `available`. When no `exec` tool is available the lane
//!     cannot run tools, so the IDE refuses to start an Autopilot mission there and offers to run it on a gateway
//!     whose signed advert says it runs tools (`offers.sandbox`, "Runs tools" in the public list). When the mission's
//!     gateway is a public one (someone else's sandbox node), the person must confirm, for that one mission, that
//!     the project copy and the check commands run on that operator's machine. Nothing is stored; the default is
//!     "not confirmed".
//!   * I8d: the plan view of a long mission -- goal, steps (the task board), last test result, the next action and
//!     the event log -- built from what the gateway already returns (`GET /v1/missions/{id}` and
//!     `GET /v1/missions/{id}/events?after=SEQ`, which also reports `last_seq` and `chain_ok`). After a disconnect the
//!     IDE asks only for events after the last sequence number it saw (kept per mission in `mission_cursors.json`),
//!     and a paused mission is resumed with the existing `POST /v1/missions/{id}/resume`.
//!
//! The shared cases in `core/tests/vectors/long_runs.json` are run by this module and by the VS Code extension
//! (`vscode-extension/src/missions/longRun.ts`), so both clients decide and show the same things.
//!
//! Inputs and trust boundaries:
//!   * Gateway answers (network, untrusted): parsed field by field with caps; unknown values become fixed words.
//!   * The person's per-mission confirmation (webview -> Rust): a boolean, checked here, never stored.
//!
//! Security controls:
//!   * Deny by default: no `exec` tool => no Autopilot start; public sandbox => explicit per-mission confirmation
//!     (NIST AC-3, AC-6; OWASP ASVS V4.1.3; CWE-862).
//!   * All text from the gateway is capped and stripped of control, bidi and zero-width characters before it is
//!     shown (CWE-117, CWE-79 defence in depth, CVE-2021-42574 "Trojan Source" style text).
//!   * List sizes are capped (tools 512, tasks 64, checks 8, events 200) and sequence numbers must grow
//!     (CWE-400, CWE-20).
//!   * The cursor file is size-capped and re-validated on load (CWE-20, CWE-400); it holds ids and numbers only.
//!
//! Dependencies: serde / serde_json (already used by the crate); `store` for capped, atomic file IO.

use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Most tool entries read from one listing.
pub const MAX_TOOLS: usize = 512;
/// Most events kept from one events answer.
pub const MAX_EVENTS: usize = 200;
/// Most missions remembered in the cursor file, and its largest size.
const MAX_CURSORS: usize = 256;
const MAX_CURSOR_FILE: u64 = 64 << 10;
const CURSOR_FILE: &str = "mission_cursors.json";

/// Removes control characters (except newline), bidi controls and zero-width characters, then caps the length.
/// SECURITY: gateway text is shown as plain text only; this keeps it from reordering or hiding what is shown.
pub fn safe_text(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| {
            let u = *c as u32;
            let bidi_or_zw =
                matches!(u, 0x00AD | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF);
            (!c.is_control() || *c == '\n') && !bidi_or_zw
        })
        .take(max)
        .collect()
}

fn text(v: &Value, key: &str, max: usize) -> String {
    safe_text(v.get(key).and_then(Value::as_str).unwrap_or(""), max)
}

fn num(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// A short lowercase word (`[a-z0-9_.-]`, 1-32), else "".
fn word(v: &Value, key: &str) -> String {
    let s = v.get(key).and_then(Value::as_str).unwrap_or("");
    let ok = !s.is_empty()
        && s.len() <= 32
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        s.to_string()
    } else {
        String::new()
    }
}

// ------------------------------------------------------------------------------------------------ I8c: tool lane

/// What the project's copy can do, from `GET /v1/projects/{id}/workspace/tools`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ToolLane {
    /// At least one available tool with `access: "exec"` (commands and tests can run).
    pub exec: bool,
    /// At least one available tool with `access: "read"`.
    pub read: bool,
    /// Operating systems of the copies that offer tools (`os` field of OS-named tools), sorted, at most 4.
    pub oses: Vec<String>,
}

/// Parses the tools listing. A malformed answer reads as "no tools" (fail closed).
pub fn tool_lane(v: &Value) -> ToolLane {
    let mut lane = ToolLane::default();
    let Some(list) = v.get("data").and_then(Value::as_array) else { return lane };
    for t in list.iter().take(MAX_TOOLS) {
        // SECURITY: only an explicit boolean true counts as available (CWE-20).
        if t.get("available").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        match t.get("access").and_then(Value::as_str) {
            Some("exec") => lane.exec = true,
            Some("read") => lane.read = true,
            _ => {}
        }
        let os = word(t, "os");
        if !os.is_empty() && !lane.oses.contains(&os) && lane.oses.len() < 4 {
            lane.oses.push(os);
        }
    }
    lane.oses.sort();
    lane
}

/// The decision before a mission starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ToolPlan {
    /// `ready`, `needs_ack` (public sandbox: the person must confirm this mission) or `no_tools` (cannot start here).
    pub lane: &'static str,
    /// The sentence the IDE shows (fixed text).
    pub message: &'static str,
}

pub const MSG_READY: &str = "";
pub const MSG_NO_TOOLS: &str = "This gateway cannot run the mission's checks: no sandbox node offers command tools for this project. Run it on a gateway that runs tools (Gateways, Public, \"Runs tools\"): link the folder there, send it, and start the mission again.";
pub const MSG_NEEDS_ACK: &str = "This is a public gateway: your project copy and the check commands run in its operator's sandbox node. Confirm for this mission to continue.";

/// Decides whether a mission of `kind` may start on a gateway with this tool lane.
///
/// * `kind` -- `autopilot` (runs checks: needs `exec`) or `improve` (proposals only: no tool requirement).
/// * `public` -- the mission's gateway was picked from the public list (`gateways::Kind::Public`).
///
/// Security: deny by default; anything but a known kind is `no_tools` (CWE-862, CWE-20).
pub fn tool_plan(kind: &str, lane: &ToolLane, public: bool) -> ToolPlan {
    let needs_tools = match kind {
        "autopilot" => true,
        "improve" => false,
        _ => return ToolPlan { lane: "no_tools", message: MSG_NO_TOOLS },
    };
    if needs_tools && !lane.exec {
        return ToolPlan { lane: "no_tools", message: MSG_NO_TOOLS };
    }
    if needs_tools && public {
        return ToolPlan { lane: "needs_ack", message: MSG_NEEDS_ACK };
    }
    ToolPlan { lane: "ready", message: MSG_READY }
}

/// Final gate before `POST /v1/missions`: `ack` is the person's per-mission confirmation (never stored).
pub fn check_start(plan: &ToolPlan, ack: bool) -> Result<(), &'static str> {
    match plan.lane {
        "ready" => Ok(()),
        "needs_ack" if ack => Ok(()),
        "needs_ack" => Err(MSG_NEEDS_ACK),
        _ => Err(MSG_NO_TOOLS),
    }
}

// ------------------------------------------------------------------------------------------------ I8d: run view

/// One step of the plan (a task of the Autopilot board).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    pub title: String,
    /// `todo`, `working`, `done`, `failed`, else `unknown`.
    pub state: &'static str,
}

/// The newest check results of the mission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LastTest {
    pub passed: i64,
    pub total: i64,
    /// Failed test count reported by the gateway (`tests_failed`).
    pub tests_failed: i64,
    /// The first failing check: its id and exit code (empty / 0 when all passed).
    pub first_failure: String,
    pub first_failure_exit: i64,
}

/// The long-horizon view of one mission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunPlan {
    pub id: String,
    pub goal: String,
    pub state: &'static str,
    pub cycle: i64,
    pub max_cycles: i64,
    pub steps: Vec<Step>,
    pub last_test: Option<LastTest>,
    /// `approve`, `wait`, `resume`, `review`, `start_new` or `none`.
    pub next_action: &'static str,
    /// Fixed sentence for `next_action`.
    pub next_text: &'static str,
    /// Where the checks ran, as reported (cleaned).
    pub environment: String,
}

fn task_state(s: &str) -> &'static str {
    match s {
        "todo" => "todo",
        "working" => "working",
        "done" => "done",
        "failed" => "failed",
        _ => "unknown",
    }
}

fn mission_state(s: &str) -> &'static str {
    match s {
        "running" => "running",
        "paused" => "paused",
        "completed" => "completed",
        "stopped" => "stopped",
        "failed" => "failed",
        "queued" => "queued",
        _ => "unknown",
    }
}

/// Next action by state (fixed text; the gateway's own reason is shown separately, cleaned).
fn next_for(state: &str, waiting: bool) -> (&'static str, &'static str) {
    if waiting {
        return ("approve", "A write or command call waits for your decision.");
    }
    match state {
        "running" | "queued" => ("wait", "The gateway works on the next cycle; new events appear here."),
        "paused" => ("resume", "Paused. Resume to continue from where it stopped."),
        "completed" => ("review", "Every check passed. Review the completion record and pull the changes."),
        "stopped" | "failed" => ("start_new", "This mission has ended. Start a new one to continue."),
        _ => ("none", ""),
    }
}

/// Builds the plan view from `GET /v1/missions/{id}`. `None` when the id is not a mission id.
pub fn run_plan(v: &Value) -> Option<RunPlan> {
    let id = text(v, "id", 64);
    if !crate::projects::id_ok(&id) {
        return None;
    }
    let state = mission_state(&word(v, "state"));
    let waiting = v.get("waiting_approval").and_then(Value::as_bool) == Some(true);
    let list = |k: &str| v.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let steps = list("tasks")
        .iter()
        .take(64)
        .map(|t| Step { title: text(t, "title", 300), state: task_state(&word(t, "state")) })
        .collect();
    let checks = list("checks");
    let last_test = if checks.is_empty() && num(v, "checks_total") == 0 {
        None
    } else {
        let failed = checks.iter().take(8).find(|c| c.get("passed").and_then(Value::as_bool) != Some(true));
        Some(LastTest {
            passed: num(v, "checks_passed"),
            total: num(v, "checks_total"),
            tests_failed: num(v, "tests_failed"),
            first_failure: failed.map(|c| word(c, "id")).unwrap_or_default(),
            first_failure_exit: failed.map(|c| num(c, "exit_code")).unwrap_or(0),
        })
    };
    let (next_action, next_text) = next_for(state, waiting);
    Some(RunPlan {
        id,
        goal: text(v, "goal", 1000),
        state,
        cycle: num(v, "cycle"),
        max_cycles: num(v, "max_cycles"),
        steps,
        last_test,
        next_action,
        next_text,
        environment: text(v, "environment", 120),
    })
}

/// One mission event as shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EventView {
    pub seq: i64,
    pub kind: String,
    pub text: String,
}

/// New events after `after`, from `GET /v1/missions/{id}/events?after=N`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EventPage {
    pub events: Vec<EventView>,
    /// The cursor to save: the newest sequence number seen (never lower than `after`).
    pub cursor: i64,
    /// The gateway's own hash-chain check of the event log.
    pub chain_ok: bool,
}

/// Reads an events answer. Events at or below `after`, or not strictly increasing, are dropped (CWE-20).
pub fn event_page(v: &Value, after: i64) -> EventPage {
    let mut cursor = after.max(0);
    let mut events = Vec::new();
    if let Some(list) = v.get("data").and_then(Value::as_array) {
        for e in list.iter().take(MAX_EVENTS) {
            let seq = num(e, "seq");
            if seq <= cursor {
                continue;
            }
            cursor = seq;
            events.push(EventView { seq, kind: word(e, "type"), text: text(e, "text", 300) });
        }
    }
    EventPage { events, cursor, chain_ok: v.get("chain_ok").and_then(Value::as_bool) == Some(true) }
}

/// The gateway path for the events after `after` (the id is checked first).
pub fn events_path(id: &str, after: i64) -> Option<String> {
    crate::projects::id_ok(id).then(|| format!("/v1/missions/{id}/events?after={}", after.max(0)))
}

// ------------------------------------------------------------------------------------------------ cursors

/// Last event sequence number seen per mission, in `mission_cursors.json` in the app data folder (no secret).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursors {
    pub missions: BTreeMap<String, i64>,
}

pub struct CursorStore {
    path: PathBuf,
}

impl CursorStore {
    pub fn new(dir: &Path) -> Self {
        CursorStore { path: dir.join(CURSOR_FILE) }
    }

    /// Loads and re-validates the file; a missing file is empty.
    pub fn load(&self) -> Result<Cursors, StoreError> {
        let mut c: Cursors = match store::read_capped(&self.path, MAX_CURSOR_FILE) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| StoreError::Bad)?,
            Err(StoreError::Missing) => Cursors::default(),
            Err(e) => return Err(e),
        };
        // SECURITY: re-validate on load (CWE-20): ids must look like ids, numbers non-negative.
        c.missions.retain(|k, v| crate::projects::id_ok(k) && *v >= 0);
        while c.missions.len() > MAX_CURSORS {
            let first = c.missions.keys().next().cloned().unwrap_or_default();
            c.missions.remove(&first);
        }
        Ok(c)
    }

    /// The saved cursor for a mission (0 = from the start).
    pub fn get(&self, id: &str) -> i64 {
        self.load().ok().and_then(|c| c.missions.get(id).copied()).unwrap_or(0)
    }

    /// Saves a cursor; it never moves backwards. Oldest-id entries are dropped past the cap.
    pub fn set(&self, id: &str, seq: i64) -> Result<(), StoreError> {
        if !crate::projects::id_ok(id) || seq < 0 {
            return Ok(());
        }
        let mut c = self.load()?;
        let e = c.missions.entry(id.to_string()).or_insert(0);
        *e = (*e).max(seq);
        while c.missions.len() > MAX_CURSORS {
            let first = c.missions.keys().next().cloned().unwrap_or_default();
            c.missions.remove(&first);
        }
        let bytes = serde_json::to_vec_pretty(&c).map_err(|_| StoreError::Bad)?;
        store::write_atomic(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    //! The shared cases in `core/tests/vectors/long_runs.json`; the VS Code extension runs the same file.
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/long_runs.json")).expect("vectors are JSON")
    }

    #[test]
    fn tool_lanes() {
        for c in vectors()["tool_lanes"].as_array().unwrap() {
            let lane = tool_lane(&c["answer"]);
            assert_eq!(lane.exec, c["exec"].as_bool().unwrap(), "{}", c["why"]);
            assert_eq!(lane.read, c["read"].as_bool().unwrap(), "{}", c["why"]);
            let oses: Vec<String> = serde_json::from_value(c["oses"].clone()).unwrap();
            assert_eq!(lane.oses, oses, "{}", c["why"]);
        }
    }

    #[test]
    fn plans() {
        for c in vectors()["plans"].as_array().unwrap() {
            let lane = ToolLane { exec: c["exec"].as_bool().unwrap(), read: true, oses: vec![] };
            let plan = tool_plan(c["kind"].as_str().unwrap(), &lane, c["public"].as_bool().unwrap());
            assert_eq!(plan.lane, c["lane"].as_str().unwrap(), "{}", c["why"]);
            assert_eq!(
                check_start(&plan, c["ack"].as_bool().unwrap()).is_ok(),
                c["start"].as_bool().unwrap(),
                "{}",
                c["why"]
            );
        }
    }

    #[test]
    fn run_plans() {
        for c in vectors()["run_plans"].as_array().unwrap() {
            let got = run_plan(&c["mission"]);
            match c.get("want") {
                Some(Value::Null) | None => assert!(got.is_none(), "{}", c["why"]),
                Some(w) => {
                    let p = got.unwrap_or_else(|| panic!("{}", c["why"]));
                    assert_eq!(serde_json::to_value(&p).unwrap(), *w, "{}", c["why"]);
                }
            }
        }
    }

    #[test]
    fn events() {
        for c in vectors()["events"].as_array().unwrap() {
            let p = event_page(&c["answer"], c["after"].as_i64().unwrap());
            assert_eq!(serde_json::to_value(&p).unwrap(), c["want"], "{}", c["why"]);
        }
        assert_eq!(
            events_path("msn_0123456789abcdef", -5).as_deref(),
            Some("/v1/missions/msn_0123456789abcdef/events?after=0")
        );
        assert_eq!(events_path("../x", 1), None);
    }

    #[test]
    fn safe_text_strips_bidi_and_controls() {
        assert_eq!(safe_text("a\u{202e}b\u{200b}c\u{1b}d\ne", 100), "abcd\ne");
        assert_eq!(safe_text("abcdef", 3), "abc");
    }

    #[test]
    fn cursors_never_go_back_and_are_capped() {
        let dir = std::env::temp_dir().join(format!("p2p-ide-cursor-{}", store::random_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = CursorStore::new(&dir);
        s.set("msn_0123456789abcdef", 7).unwrap();
        s.set("msn_0123456789abcdef", 3).unwrap();
        assert_eq!(s.get("msn_0123456789abcdef"), 7);
        s.set("bad id!", 9).unwrap();
        assert_eq!(s.load().unwrap().missions.len(), 1);
        for i in 0..300 {
            s.set(&format!("msn_{i:016x}"), i).unwrap();
        }
        assert!(s.load().unwrap().missions.len() <= MAX_CURSORS);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
