//! bench_scores -- benchmark scores in the model picker, and minimum scores ("floors") per kind of work (NBS-51).
//!
//! Purpose: nexus-engine's `nexus-bench` turns signed benchmark records into two local files. This module reads both,
//! finds the entry of a model the active gateway offers, and decides before every send whether that model is good
//! enough for the kind of work it is about to do:
//!
//!   * `nexus-bench-scores-v1` (`nexus-bench export`): one score per model type (`t2t` = text to text, 0 to 1000) and
//!     the NEXUS Universal Score. It mixes results published elsewhere with results from own runs and states the
//!     published share, so the picker can say "partly published" instead of "measured";
//!   * `nexus-bench-hardware-v1` (`nexus-bench host export`): single benchmarks (HumanEval+, BFCL, GSM8K ...) measured
//!     on each class of computer. The person names this computer's class.
//!
//! A floor belongs to a [`Role`] (chat, agent, Autopilot, Auto Improve) and has one of two shapes, the same ones the
//! NEXUS gateway, 9Router and TandemForge use:
//!   `{"benchmark": "humaneval-plus", "min": 0.6}` (the raw value on the computer that runs the model) or
//!   `{"type": "t2t", "min": 600, "view": "all"}` (0 to 1000; `"view": "network"` refuses published claims).
//!
//! Who checks a benchmark floor depends on where the model runs ([`Place`]): on this computer the hardware file
//! decides; behind a P2P-AI gateway the gateway decides per node (`requirements.min_score`), and only a gateway that
//! was seen to understand that field gets the request (client.rs `knows_min_score`); anywhere else nobody can check
//! it, so nothing is sent.
//!
//! How a model finds its entry: the entry the person picked for it, else its name, folded the same way on both sides
//! ([`name_key`]). Nothing is matched by prefix or likeness, and a name that two entries share matches neither.
//!
//! Inputs and trust boundaries:
//!   * The two files are local, unsigned, derived data, chosen in the OS file dialog (never typed by the webview).
//!     Whoever can write them decides which models pass, so they belong in a folder only the person can write.
//!   * Floors, picks and the class come from the webview; model names come from a gateway. Both are untrusted.
//!
//! Security controls:
//!   * Fail closed (CWE-636, NIST SC-24): with a floor set, a missing or damaged file, an unknown model, a missing
//!     benchmark, an unknown class or damaged settings all mean "not good enough", with the reason.
//!   * Strict parsing (CWE-20): format name, exact fields, types and ranges; one bad entry refuses the whole file.
//!     Sizes and counts are capped (CWE-400, CWE-770); links and special files are refused (CWE-59, store.rs).
//!   * Published claims are labelled and never shown as measured here (CWE-345).
//!   * Messages hold the model's name, benchmark titles and numbers, never a path or file content (CWE-209).
//!
//! Dependencies: serde / serde_json (already used by the crate); `store` for capped, atomic file IO.

use crate::client::{Client, NetError};
use crate::gateways::Kind;
use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const SCORES_FORMAT: &str = "nexus-bench-scores-v1";
pub const HARDWARE_FORMAT: &str = "nexus-bench-hardware-v1";
/// SECURITY: caps before and after parsing (CWE-400, CWE-770). The counts are the formats' own limits.
pub const MAX_FILE: u64 = 32 << 20;
const MAX_MODELS: usize = 200_000;
const MAX_TYPES: usize = 32;
const MAX_CLASSES: usize = 64;
const MAX_BENCHMARKS: usize = 4096;
const MAX_MICRO: i64 = 1_000_000_000_000_000;
/// Most floors for one role, and most hand-picked entries.
pub const MAX_FLOORS: usize = 4;
const MAX_PINS: usize = 2000;
/// Our own settings file in the app data folder (no secret in it) and its cap.
const FILE: &str = "bench-scores.json";
const MAX_SETTINGS: u64 = 1 << 20;

/// Benchmarks shown first: coding, tool use, following instructions, then reasoning.
const FIRST: [&str; 10] = [
    "livecodebench",
    "humaneval-plus",
    "mbpp-plus",
    "bigcodebench",
    "swe-bench-verified",
    "aider-polyglot",
    "bfcl",
    "tau2-bench",
    "ifeval",
    "gsm8k",
];

/// The kinds of work a model does for this IDE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Chat with Tools off: the model only answers.
    Chat,
    /// Chat with Tools on: the model reads files, proposes edits and may run commands.
    Agent,
    /// An Autopilot mission on the gateway.
    Autopilot,
    /// An Auto Improve mission on the gateway.
    Improve,
}

impl Role {
    pub const ALL: [Role; 4] = [Role::Chat, Role::Agent, Role::Autopilot, Role::Improve];

    /// Missions run as jobs on the gateway, which has no benchmark check for them.
    fn is_mission(self) -> bool {
        matches!(self, Role::Autopilot | Role::Improve)
    }

    /// The kind of work in a sentence.
    fn title(self) -> &'static str {
        match self {
            Role::Chat => "chat",
            Role::Agent => "agent work",
            Role::Autopilot => "Autopilot",
            Role::Improve => "Auto Improve",
        }
    }
}

/// Which evidence a type floor accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    /// Everything, results published elsewhere included.
    #[default]
    All,
    /// Only results that network computers measured.
    Network,
}

/// One minimum score.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Floor {
    Benchmark(BenchmarkFloor),
    Type(TypeFloor),
}

/// A raw benchmark value (0.6 = 60 % for a share), judged where the model runs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkFloor {
    pub benchmark: String,
    pub min: f64,
}

/// A 0 to 1000 score for a model type, or for `universal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeFloor {
    #[serde(rename = "type")]
    pub signature: String,
    pub min: u32,
    #[serde(default)]
    pub view: View,
}

impl Floor {
    fn measure(&self) -> (bool, &str) {
        match self {
            Floor::Benchmark(f) => (true, &f.benchmark),
            Floor::Type(f) => (false, &f.signature),
        }
    }
}

/// Where the active gateway runs its models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// On this computer (NEXUS Engine, or a model server on 127.0.0.1): the hardware file can answer.
    ThisComputer,
    /// On the nodes of a P2P-AI gateway that understands `requirements.min_score`: the gateway answers.
    Gateway,
    /// Somewhere nobody can check.
    Elsewhere,
}

/// Fixed errors; `message()` holds no path and no file content (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchError {
    Off,
    Unreadable,
    TooBig,
    BadJson,
    BadFormat,
    TooManyModels,
    BadModel,
    BadClass,
    BadFloor,
    TwoFloors,
    TooManyFloors,
    MissionBenchmark,
    BadPick,
    TooManyPicks,
    Settings,
    Store(StoreError),
}

impl BenchError {
    /// A sentence safe to show in the UI.
    pub fn message(&self) -> &'static str {
        match self {
            BenchError::Off => "no benchmark file is chosen",
            BenchError::Unreadable => "the benchmark file is missing, is not a plain file or can't be read",
            BenchError::TooBig => "the benchmark file is larger than 32 MiB",
            BenchError::BadJson => "the benchmark file is not valid JSON or has an unknown field",
            BenchError::BadFormat => "the benchmark file is not in the expected NEXUS format",
            BenchError::TooManyModels => "the benchmark file lists too many models",
            BenchError::BadModel => "the benchmark file has a damaged entry",
            BenchError::BadClass => "the hardware class is lower-case letters, digits and dashes, such as gpu-24g",
            BenchError::BadFloor => {
                "a minimum needs a benchmark and a number of 0 or more, or a type and a whole number from 0 to 1000"
            }
            BenchError::TwoFloors => "one minimum per benchmark or type",
            BenchError::TooManyFloors => "at most 4 minimum scores for one kind of work",
            BenchError::MissionBenchmark => {
                "missions run on the gateway's computers, which can't check a benchmark for them; use a type minimum"
            }
            BenchError::BadPick => "that model or benchmark entry is not known",
            BenchError::TooManyPicks => "too many hand-picked entries",
            BenchError::Settings => {
                "the saved benchmark settings are damaged; reset them in Gateways, Benchmark scores"
            }
            BenchError::Store(e) => e.message(),
        }
    }
}

// --- strict readers ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawType {
    signature: String,
    score: u32,
    coverage_milli: u32,
    provisional: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScores {
    model: String,
    names: Vec<String>,
    #[serde(default)]
    universal: Option<u32>,
    #[serde(default)]
    universal_network: Option<u32>,
    #[serde(default)]
    peak: Option<u32>,
    quality_milli: u32,
    breadth_milli: u32,
    imported_milli: u32,
    benchmarks: u32,
    types: Vec<RawType>,
    #[serde(default)]
    score_per_gib: Option<f64>,
    #[serde(default)]
    tokens_per_second: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScoresFile {
    format: String,
    scoring_version: String,
    created_at: String,
    models: Vec<RawScores>,
}

/// One type score.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TypeScore {
    pub signature: String,
    /// 0..1000.
    pub score: u32,
    /// Few benchmarks behind it.
    pub provisional: bool,
}

/// One model of a scores file.
#[derive(Clone, Debug)]
pub struct ScoreEntry {
    pub model: String,
    pub names: Vec<String>,
    pub types: Vec<TypeScore>,
    pub universal: Option<u32>,
    pub universal_network: Option<u32>,
    /// Share of the evidence that was published elsewhere, thousandths.
    pub imported_milli: u32,
}

/// A checked scores file.
#[derive(Debug)]
pub struct ScoresFile {
    pub created_at: String,
    entries: Vec<ScoreEntry>,
    by_id: HashMap<String, usize>,
    /// Name key -> entry. `None` = two entries share the name, so it matches neither (CWE-345).
    by_key: HashMap<String, Option<usize>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRow {
    benchmark: String,
    title: String,
    unit: String,
    lower_is_better: bool,
    hosts: u32,
    value_micro: i64,
    gap_milli: u32,
    worst_micro: i64,
    best_micro: i64,
    min_items: u32,
    newest: String,
    #[serde(default)]
    tokens_per_second: Option<f64>,
    speed_hosts: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClass {
    class: String,
    hosts: u32,
    hosts_with_card: u32,
    #[serde(default)]
    peak_memory_mib: Option<u64>,
    memory_hosts: u32,
    benchmarks: Vec<RawRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModelHardware {
    model: String,
    hardware: Vec<RawClass>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHardwareFile {
    format: String,
    scoring_version: String,
    created_at: String,
    max_age_days: u32,
    min_items: u32,
    admitted_only: bool,
    cards_only: bool,
    models: Vec<RawModelHardware>,
}

/// One benchmark of one model on one class of computer.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchRow {
    pub benchmark: String,
    pub title: String,
    pub unit: String,
    pub lower_is_better: bool,
    pub hosts: u32,
    pub value_micro: i64,
    pub min_items: u32,
    pub newest: String,
}

/// A checked hardware file: model CID -> class -> rows.
#[derive(Debug)]
pub struct HardwareFile {
    pub created_at: String,
    pub admitted_only: bool,
    models: HashMap<String, BTreeMap<String, Vec<BenchRow>>>,
    /// Classes in the file, those with the most models first.
    classes: Vec<String>,
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

fn dashed_ok(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0] != b'-'
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn signature_ok(s: &str) -> bool {
    (1..=16).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn cid_ok(s: &str) -> bool {
    (21..=128).contains(&s.len())
        && s.starts_with('b')
        && s.bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
}

/// `YYYY-MM-DDTHH:MM:SSZ` by shape.
fn time_ok(s: &str) -> bool {
    let mask = b"0000-00-00T00:00:00Z";
    s.len() == mask.len() && s.bytes().zip(mask).all(|(c, m)| if *m == b'0' { c.is_ascii_digit() } else { c == *m })
}

fn speed_ok(v: Option<f64>) -> bool {
    v.is_none_or(|x| x.is_finite() && x >= 0.0)
}

/// The comparable form of a model name: the part after the last `/`, without Ollama's default `:latest` tag, lower
/// case, every run of characters other than letters, digits and `.` as one `-`. `OpenAI/GPT-5 Mini` and `gpt-5:mini`
/// both give `gpt-5-mini`. The same rule as 9Router's and TandemForge's, so one scores file means the same in all.
pub fn name_key(name: &str) -> String {
    let last = name.split('#').next().unwrap_or("").rsplit('/').next().unwrap_or("").to_lowercase();
    let last = last.strip_suffix(":latest").unwrap_or(&last);
    let mut out = String::with_capacity(last.len().min(200));
    let mut gap = false;
    for c in last.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' {
            if gap && !out.is_empty() {
                out.push('-');
            }
            gap = false;
            out.push(c);
        } else {
            gap = true;
        }
        if out.len() >= 200 {
            break;
        }
    }
    out.truncate(200); // every character in it is one byte
    out
}

/// Reads a `nexus-bench-scores-v1` file. One bad entry refuses the file, so it can't hide behind good ones.
pub fn parse_scores(bytes: &[u8]) -> Result<ScoresFile, BenchError> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(BenchError::TooBig);
    }
    // SECURITY: exact fields and types; serde refuses unknown fields and a field given twice (CWE-20).
    let f: RawScoresFile = serde_json::from_slice(bytes).map_err(|_| BenchError::BadJson)?;
    if f.format != SCORES_FORMAT || !text_ok(&f.scoring_version, 32) || !time_ok(&f.created_at) {
        return Err(BenchError::BadFormat);
    }
    if f.models.len() > MAX_MODELS {
        return Err(BenchError::TooManyModels);
    }
    let milli = |v: u32| v <= 1000;
    let (mut entries, mut by_id, mut by_key) = (Vec::with_capacity(f.models.len()), HashMap::new(), HashMap::new());
    for m in f.models {
        let types: BTreeSet<&str> = m.types.iter().map(|t| t.signature.as_str()).collect();
        let ok = text_ok(&m.model, 200)
            && m.names.len() <= 16
            && m.names.iter().all(|n| text_ok(n, 200))
            && m.types.len() <= MAX_TYPES
            && types.len() == m.types.len()
            && m.types.iter().all(|t| signature_ok(&t.signature) && milli(t.score) && milli(t.coverage_milli))
            && [m.quality_milli, m.breadth_milli, m.imported_milli].into_iter().all(milli)
            && [m.universal, m.universal_network, m.peak].into_iter().flatten().all(milli)
            && speed_ok(m.score_per_gib)
            && speed_ok(m.tokens_per_second)
            && m.benchmarks <= 1_000_000;
        let at = entries.len();
        if !ok || by_id.insert(m.model.clone(), at).is_some() {
            return Err(BenchError::BadModel);
        }
        let bare = m.model.strip_prefix("name:").or_else(|| m.model.strip_prefix("id:")).unwrap_or(&m.model);
        let keys: BTreeSet<String> = m.names.iter().map(String::as_str).chain([bare]).map(name_key).collect();
        for k in keys.into_iter().filter(|k| !k.is_empty()) {
            // SECURITY: two different models under one name: the name matches neither (CWE-345).
            by_key.entry(k).and_modify(|e| *e = None).or_insert(Some(at));
        }
        entries.push(ScoreEntry {
            model: m.model,
            names: m.names,
            types: m
                .types
                .into_iter()
                .map(|t| TypeScore { signature: t.signature, score: t.score, provisional: t.provisional })
                .collect(),
            universal: m.universal,
            universal_network: m.universal_network,
            imported_milli: m.imported_milli,
        });
    }
    Ok(ScoresFile { created_at: f.created_at, entries, by_id, by_key })
}

fn row_ok(r: &RawRow, class_hosts: u32, min_items: u32) -> bool {
    let (low, high) = if r.lower_is_better { (r.best_micro, r.worst_micro) } else { (r.worst_micro, r.best_micro) };
    dashed_ok(&r.benchmark, 64)
        && text_ok(&r.title, 200)
        && text_ok(&r.unit, 32)
        && (1..=class_hosts).contains(&r.hosts)
        && [r.value_micro, r.worst_micro, r.best_micro].iter().all(|v| (-MAX_MICRO..=MAX_MICRO).contains(v))
        && low <= r.value_micro
        && r.value_micro <= high
        && r.gap_milli <= 1000
        && (min_items..=10_000_000).contains(&r.min_items)
        && time_ok(&r.newest)
        && r.speed_hosts <= r.hosts
        && r.tokens_per_second.is_some() == (r.speed_hosts > 0)
        && speed_ok(r.tokens_per_second)
}

/// Reads a `nexus-bench-hardware-v1` file (same rules as [`parse_scores`]).
pub fn parse_hardware(bytes: &[u8]) -> Result<HardwareFile, BenchError> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(BenchError::TooBig);
    }
    let f: RawHardwareFile = serde_json::from_slice(bytes).map_err(|_| BenchError::BadJson)?;
    if f.format != HARDWARE_FORMAT
        || !text_ok(&f.scoring_version, 32)
        || !time_ok(&f.created_at)
        || !(1..=3650).contains(&f.max_age_days)
        || !(1..=10_000_000).contains(&f.min_items)
    {
        return Err(BenchError::BadFormat);
    }
    if f.models.len() > MAX_MODELS {
        return Err(BenchError::TooManyModels);
    }
    let _ = f.cards_only; // part of the format; shown by nexus-bench itself
    let mut models = HashMap::with_capacity(f.models.len());
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for m in f.models {
        if !cid_ok(&m.model) || m.hardware.is_empty() || m.hardware.len() > MAX_CLASSES {
            return Err(BenchError::BadModel);
        }
        let mut classes: BTreeMap<String, Vec<BenchRow>> = BTreeMap::new();
        for c in m.hardware {
            let ids: BTreeSet<&str> = c.benchmarks.iter().map(|r| r.benchmark.as_str()).collect();
            let ok = dashed_ok(&c.class, 48)
                && c.hosts >= 1
                && c.hosts_with_card <= c.hosts
                && c.memory_hosts <= c.hosts
                && c.peak_memory_mib.is_some() == (c.memory_hosts > 0)
                && c.peak_memory_mib.is_none_or(|v| (1..=64 << 20).contains(&v))
                && !c.benchmarks.is_empty()
                && c.benchmarks.len() <= MAX_BENCHMARKS
                && ids.len() == c.benchmarks.len()
                && c.benchmarks.iter().all(|r| row_ok(r, c.hosts, f.min_items));
            if !ok {
                return Err(BenchError::BadModel);
            }
            let rows = c
                .benchmarks
                .into_iter()
                .map(|r| BenchRow {
                    benchmark: r.benchmark,
                    title: r.title,
                    unit: r.unit,
                    lower_is_better: r.lower_is_better,
                    hosts: r.hosts,
                    value_micro: r.value_micro,
                    min_items: r.min_items,
                    newest: r.newest,
                })
                .collect();
            *seen.entry(c.class.clone()).or_default() += 1;
            if classes.insert(c.class, rows).is_some() {
                return Err(BenchError::BadModel);
            }
        }
        if models.insert(m.model, classes).is_some() {
            return Err(BenchError::BadModel);
        }
    }
    let mut classes: Vec<(String, usize)> = seen.into_iter().collect();
    classes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let classes = classes.into_iter().take(MAX_CLASSES).map(|(c, _)| c).collect();
    Ok(HardwareFile { created_at: f.created_at, admitted_only: f.admitted_only, models, classes })
}

// --- settings and files -----------------------------------------------------------------------------------------

/// The person's choices. Kept in the app data folder; every part is checked again when it is read.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Absolute paths, chosen in the OS file dialog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scores_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_file: Option<PathBuf>,
    /// This computer's class as the hardware file spells it (`gpu-24g`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_class: Option<String>,
    /// Model name as the gateway lists it -> the entry the person picked for it.
    pub picks: BTreeMap<String, String>,
    pub floors: BTreeMap<Role, Vec<Floor>>,
}

/// Checks the floors of one role.
///
/// Security: a floor that is not understood is an error and never "no floor" (CWE-636); allow-listed shapes, types and
/// ranges (CWE-20).
pub fn check_floors(role: Role, floors: &[Floor]) -> Result<(), BenchError> {
    if floors.len() > MAX_FLOORS {
        return Err(BenchError::TooManyFloors);
    }
    let mut seen = BTreeSet::new();
    for f in floors {
        let ok = match f {
            Floor::Benchmark(b) => {
                if role.is_mission() {
                    return Err(BenchError::MissionBenchmark);
                }
                // (0..=1e6) is false for NaN, so no odd number gets through.
                dashed_ok(&b.benchmark, 64) && (0.0..=1_000_000.0).contains(&b.min)
            }
            Floor::Type(t) => (t.signature == "universal" || signature_ok(&t.signature)) && t.min <= 1000,
        };
        if !ok {
            return Err(BenchError::BadFloor);
        }
        if !seen.insert(f.measure()) {
            return Err(BenchError::TwoFloors);
        }
    }
    Ok(())
}

fn entry_ok(id: &str) -> bool {
    text_ok(id, 200)
}

impl Settings {
    fn check(&self) -> Result<(), BenchError> {
        let absolute = |p: &Option<PathBuf>| p.as_ref().is_none_or(|p| p.is_absolute()); // CWE-73
        let ok = absolute(&self.scores_file)
            && absolute(&self.hardware_file)
            && self.hardware_class.as_ref().is_none_or(|c| dashed_ok(c, 48))
            && self.picks.len() <= MAX_PINS
            && self.picks.iter().all(|(m, e)| crate::client::check_model(m).is_ok() && entry_ok(e))
            && self.floors.iter().all(|(r, f)| check_floors(*r, f).is_ok());
        if ok {
            Ok(())
        } else {
            Err(BenchError::Settings)
        }
    }
}

/// Which of the two benchmark files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    Scores,
    Hardware,
}

/// What identifies one version of a file, so a changed file is read again without a restart.
type Ident = (PathBuf, u64, Option<SystemTime>);
type Slot<T> = Mutex<Option<(Ident, Result<Arc<T>, BenchError>)>>;
static SCORES: Slot<ScoresFile> = Mutex::new(None);
static HARDWARE: Slot<HardwareFile> = Mutex::new(None);

fn read(path: &Path) -> Result<Vec<u8>, BenchError> {
    // SECURITY: a regular file at an absolute path, never a link, and capped before and while reading (store.rs;
    // CWE-59, CWE-73, CWE-400).
    if !path.is_absolute() {
        return Err(BenchError::Unreadable);
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > MAX_FILE) {
        return Err(BenchError::TooBig);
    }
    store::read_capped(path, MAX_FILE).map_err(|_| BenchError::Unreadable)
}

fn load<T>(
    slot: &Slot<T>,
    path: Option<&PathBuf>,
    parse: fn(&[u8]) -> Result<T, BenchError>,
) -> Result<Arc<T>, BenchError> {
    let path = path.ok_or(BenchError::Off)?;
    let meta = std::fs::symlink_metadata(path).map_err(|_| BenchError::Unreadable)?;
    let ident: Ident = (path.clone(), meta.len(), meta.modified().ok());
    // A poisoned lock only means another thread panicked while it held a finished value; read the file again then.
    if let Ok(kept) = slot.lock() {
        if let Some((_, value)) = kept.as_ref().filter(|(i, _)| *i == ident) {
            return value.clone();
        }
    }
    let value = read(path).and_then(|b| parse(&b)).map(Arc::new);
    if let Ok(mut kept) = slot.lock() {
        *kept = Some((ident, value.clone()));
    }
    value
}

/// The settings file of this module.
pub struct BenchStore {
    path: PathBuf,
}

impl BenchStore {
    /// `dir` is the app's data folder, chosen by the shell.
    pub fn new(dir: &Path) -> BenchStore {
        BenchStore { path: dir.join(FILE) }
    }

    /// The saved choices; a missing file means none.
    ///
    /// Security: damaged settings are an error, not "no floors", because nobody can tell what they asked for
    /// (CWE-636). The person clears them with [`BenchStore::reset`].
    pub fn settings(&self) -> Result<Settings, BenchError> {
        let bytes = match store::read_capped(&self.path, MAX_SETTINGS) {
            Ok(b) => b,
            Err(StoreError::Missing) => return Ok(Settings::default()),
            Err(_) => return Err(BenchError::Settings),
        };
        let s: Settings = serde_json::from_slice(&bytes).map_err(|_| BenchError::Settings)?;
        s.check()?;
        Ok(s)
    }

    fn save(&self, s: &Settings) -> Result<(), BenchError> {
        s.check()?;
        let bytes = serde_json::to_vec_pretty(s).map_err(|_| BenchError::Store(StoreError::Bad))?;
        store::write_atomic(&self.path, &bytes).map_err(BenchError::Store)
    }

    /// Forgets every choice of this module: files, class, picks and floors.
    pub fn reset(&self) -> Result<(), BenchError> {
        self.save(&Settings::default())
    }

    /// Chooses (or, with `None`, clears) a benchmark file. A file is accepted only when all of it can be read now, so
    /// a wrong choice shows at once and not at the next message.
    pub fn set_file(&self, kind: FileKind, path: Option<PathBuf>) -> Result<(), BenchError> {
        let mut s = self.settings()?;
        if let Some(p) = &path {
            let bytes = read(p)?;
            match kind {
                FileKind::Scores => drop(parse_scores(&bytes)?),
                FileKind::Hardware => drop(parse_hardware(&bytes)?),
            }
        }
        match kind {
            FileKind::Scores => s.scores_file = path,
            FileKind::Hardware => s.hardware_file = path,
        }
        self.save(&s)
    }

    /// Names this computer's class; empty clears it.
    pub fn set_class(&self, class: &str) -> Result<(), BenchError> {
        let class = class.trim();
        if !class.is_empty() && !dashed_ok(class, 48) {
            return Err(BenchError::BadClass);
        }
        let mut s = self.settings()?;
        s.hardware_class = (!class.is_empty()).then(|| class.to_string());
        self.save(&s)
    }

    /// Replaces the floors of one role; an empty list removes them.
    pub fn set_floors(&self, role: Role, floors: Vec<Floor>) -> Result<(), BenchError> {
        check_floors(role, &floors)?;
        let mut s = self.settings()?;
        if floors.is_empty() {
            s.floors.remove(&role);
        } else {
            s.floors.insert(role, floors);
        }
        self.save(&s)
    }

    /// Picks the entry of a model by hand (`None` = by name again). The entry must be in one of the loaded files.
    pub fn set_pick(&self, model: &str, entry: Option<&str>) -> Result<(), BenchError> {
        crate::client::check_model(model).map_err(|_| BenchError::BadPick)?;
        let book = self.book()?;
        let mut s = book.settings.clone();
        match entry {
            None => drop(s.picks.remove(model)),
            Some(e) => {
                let known = book.scores.as_ref().is_ok_and(|f| f.by_id.contains_key(e))
                    || book.hardware.as_ref().is_ok_and(|f| f.models.contains_key(e));
                if !known {
                    return Err(BenchError::BadPick);
                }
                if !s.picks.contains_key(model) && s.picks.len() >= MAX_PINS {
                    return Err(BenchError::TooManyPicks);
                }
                s.picks.insert(model.to_string(), e.to_string());
            }
        }
        self.save(&s)
    }

    /// The settings with both files read, ready to answer questions.
    pub fn book(&self) -> Result<Book, BenchError> {
        self.settings().map(Book::open)
    }

    /// The one gate for minimum scores: decides whether `model` may do the work of `role` through `client`, and returns
    /// the client to use: the same one, or one that asks the gateway to check a benchmark minimum on its nodes. Call it
    /// off the UI thread, right before the work starts.
    ///
    /// # Errors
    /// A sentence for the person. Nothing of the conversation was sent.
    ///
    /// Security: every doubt stops the work (CWE-636): damaged settings, a file that can't be read, a model nobody
    /// scored, a gateway that can't check a benchmark or doesn't answer the question.
    pub fn admit(&self, role: Role, model: &str, client: Client) -> Result<Client, String> {
        let settings = self.settings().map_err(|e| e.message().to_string())?;
        if settings.floors.get(&role).is_none_or(Vec::is_empty) {
            return Ok(client); // nothing is asked, so no file is read
        }
        let book = Book::open(settings);
        // The gateway is asked only when a benchmark minimum needs the answer.
        let place = if book.asks_benchmark(role) {
            client
                .place(model)
                .map_err(|e| format!("not sent, your minimum score can't be checked: {}", e.message()))?
        } else {
            Place::Elsewhere
        };
        match book.judge(role, model, place) {
            Ok(Verdict::Go) => Ok(client),
            Ok(Verdict::AskGateway(v)) => Ok(client.with_min_score(Some(v))),
            Err(why) => {
                Err(format!("not sent, your minimum score for {} is not met. {}", role.title(), why.join(". ")))
            }
        }
    }
}

// --- answers ----------------------------------------------------------------------------------------------------

/// Settings and checked files.
pub struct Book {
    pub settings: Settings,
    scores: Result<Arc<ScoresFile>, BenchError>,
    hardware: Result<Arc<HardwareFile>, BenchError>,
}

/// What must still happen before a model is used.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Nothing is asked, or everything asked is met here.
    Go,
    /// Everything this computer can check is met; the gateway must check this `requirements.min_score` per node.
    AskGateway(Value),
}

/// One file as the settings panel shows it. Security: the path goes back only to the person who chose it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FileView {
    pub path: Option<String>,
    /// `off`, `ok` or `error`.
    pub state: &'static str,
    pub message: &'static str,
    pub models: usize,
    pub created_at: Option<String>,
}

/// Something a floor can be set on.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Measure {
    /// `type` or `benchmark`.
    pub kind: &'static str,
    pub id: String,
    pub title: String,
    /// `milli` for a type score, else the benchmark's unit (`fraction` = shown as percent).
    pub unit: String,
}

/// The settings panel's data.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Status {
    pub scores: FileView,
    pub hardware: FileView,
    pub hardware_class: Option<String>,
    /// Classes the hardware file knows.
    pub classes: Vec<String>,
    /// Only results of keys the exporter admitted were counted.
    pub admitted_only: bool,
    pub measures: Vec<Measure>,
    pub floors: BTreeMap<Role, Vec<Floor>>,
}

/// A type score for the picker.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TypeView {
    pub signature: String,
    pub title: String,
    pub score: u32,
    pub provisional: bool,
}

/// A benchmark measured on this computer's class.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RowView {
    pub benchmark: String,
    pub title: String,
    /// The value with its unit, ready to show.
    pub shown: String,
    pub hosts: u32,
    pub items: u32,
    pub newest: String,
}

/// What the picker shows for one model.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ModelView {
    pub model: String,
    /// `picked`, `name`, `shared` (two entries have this name) or `none`; `off` or `error` when there is no scores file
    /// to look in.
    pub matched: &'static str,
    pub entry: Option<String>,
    pub name: Option<String>,
    pub types: Vec<TypeView>,
    pub universal: Option<u32>,
    /// Share published elsewhere, thousandths. Shown whenever it is not 0 (CWE-345).
    pub imported_milli: u32,
    pub measured: Vec<RowView>,
    /// Kind of work -> why this model is not good enough for it. Missing = fine, or nothing is asked.
    pub refused: BTreeMap<Role, Vec<String>>,
    /// Kind of work -> minimums that only the gateway can check.
    pub gateway: BTreeMap<Role, Vec<String>>,
}

/// An entry found by hand.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Hit {
    pub entry: String,
    pub name: String,
    pub text_score: Option<u32>,
    pub imported: bool,
}

impl ScoresFile {
    /// The entry kept under exactly this content id.
    pub(crate) fn by_id(&self, id: &str) -> Option<&ScoreEntry> {
        self.by_id.get(id).map(|i| &self.entries[*i])
    }

    /// The entry with this name; none when two entries share it (CWE-345).
    pub(crate) fn by_name(&self, name: &str) -> Option<&ScoreEntry> {
        (*self.by_key.get(&name_key(name))?).map(|i| &self.entries[i])
    }

    /// All entries.
    pub(crate) fn entries(&self) -> &[ScoreEntry] {
        &self.entries
    }
}

/// `t2t` -> `text to text`; an unknown one stays as it is.
pub fn signature_title(signature: &str) -> String {
    let word = |c: char| match c {
        't' => Some("text"),
        'i' => Some("images"),
        'a' => Some("sound"),
        'v' => Some("video"),
        'd' => Some("3D"),
        _ => None,
    };
    let side = |s: &str| s.chars().map(word).collect::<Option<Vec<_>>>().filter(|v| !v.is_empty());
    match signature.split_once('2').map(|(l, r)| (side(l), side(r))) {
        Some((Some(l), Some(r))) => format!("{} to {}", l.join(" and "), r.join(" and ")),
        _ => signature.to_string(),
    }
}

/// `58.2 %` for a share, else the number and its unit.
fn shown(unit: &str, micro: i64) -> String {
    let v = micro as f64 / 1e6;
    if unit.starts_with("fraction") {
        format!("{:.1} %", v * 100.0)
    } else {
        format!("{v} {unit}")
    }
}

/// Whole millionths, so 0.6 means 0.6 and not the nearest binary fraction.
fn micro(v: f64) -> i64 {
    (v * 1e6).round() as i64
}

fn rank(benchmark: &str) -> usize {
    FIRST.iter().position(|b| *b == benchmark).unwrap_or(FIRST.len())
}

impl Book {
    /// Reads both files (or takes the kept copies when they did not change).
    fn open(settings: Settings) -> Book {
        Book {
            scores: load(&SCORES, settings.scores_file.as_ref(), parse_scores),
            hardware: load(&HARDWARE, settings.hardware_file.as_ref(), parse_hardware),
            settings,
        }
    }

    /// The checked scores file, or why there is none ([`BenchError::Off`] = none chosen). Read by the community panel
    /// (community_scores.rs, CSH-33).
    pub(crate) fn scores(&self) -> Result<&ScoresFile, &BenchError> {
        self.scores.as_deref()
    }

    /// The scores entry of a model and how it was found.
    fn entry(&self, model: &str) -> (Option<&ScoreEntry>, &'static str) {
        let Ok(f) = &self.scores else { return (None, "none") };
        if let Some(id) = self.settings.picks.get(model) {
            // SECURITY: a picked entry that the file no longer has is unknown, never another model (CWE-636).
            return (f.by_id.get(id).map(|i| &f.entries[*i]), "picked");
        }
        match f.by_key.get(&name_key(model)) {
            None => (None, "none"),
            Some(None) => (None, "shared"),
            Some(Some(i)) => (Some(&f.entries[*i]), "name"),
        }
    }

    /// Benchmarks measured for a model on this computer's class. The hardware file knows models by content id only, so
    /// the id comes from the picked entry or from the scores entry with the same name.
    fn measured(&self, model: &str) -> &[BenchRow] {
        let (Ok(f), Some(class)) = (&self.hardware, &self.settings.hardware_class) else { return &[] };
        let id = match self.settings.picks.get(model) {
            Some(id) => Some(id.as_str()),
            None => self.entry(model).0.map(|e| e.model.as_str()),
        };
        id.and_then(|id| f.models.get(id)).and_then(|m| m.get(class)).map(Vec::as_slice).unwrap_or(&[])
    }

    fn row_meta(&self, benchmark: &str) -> Option<&BenchRow> {
        let f = self.hardware.as_ref().ok()?;
        f.models.values().flat_map(BTreeMap::values).flatten().find(|r| r.benchmark == benchmark)
    }

    /// `HumanEval+ at least 60.0 %`, or `text to text score at least 600 of 1000`.
    pub fn describe(&self, floor: &Floor) -> String {
        match floor {
            Floor::Benchmark(b) => match self.row_meta(&b.benchmark) {
                Some(r) => format!("{} at least {}", r.title, shown(&r.unit, micro(b.min))),
                None => format!("{} at least {}", b.benchmark, b.min),
            },
            Floor::Type(t) => {
                let what = if t.signature == "universal" {
                    "Universal Score".to_string()
                } else {
                    format!("{} score", signature_title(&t.signature))
                };
                let only = if t.view == View::Network { ", published claims don't count" } else { "" };
                format!("{what} at least {} of 1000{only}", t.min)
            }
        }
    }

    /// Why `model` does not meet a floor on this computer; `None` = it does.
    fn fails(&self, model: &str, floor: &Floor) -> Option<String> {
        let need = self.describe(floor);
        let t = match floor {
            Floor::Benchmark(b) => {
                if let Err(e) = &self.hardware {
                    return Some(format!("{need}: {} (results measured on this kind of computer)", e.message()));
                }
                let Some(class) = &self.settings.hardware_class else {
                    return Some(format!("{need}: this computer's hardware class is not set"));
                };
                let Some(r) = self.measured(model).iter().find(|r| r.benchmark == b.benchmark) else {
                    return Some(format!("{need}: {model} has no result for it on {class}"));
                };
                if r.lower_is_better {
                    return Some(format!("{need}: a lower value is better there, so it can't be a minimum"));
                }
                return (r.value_micro < micro(b.min))
                    .then(|| format!("{need}: {model} has {} here", shown(&r.unit, r.value_micro)));
            }
            Floor::Type(t) => t,
        };
        if let Err(e) = &self.scores {
            return Some(format!("{need}: {}", e.message()));
        }
        let (entry, how) = self.entry(model);
        let Some(entry) = entry else {
            let why = match how {
                "shared" => "two entries have this name; pick one in Gateways, Benchmark scores",
                "picked" => "the picked entry is no longer in the file",
                _ => "no benchmark entry; pick one in Gateways, Benchmark scores",
            };
            return Some(format!("{need}: {model}: {why}"));
        };
        let score = match (t.signature.as_str(), t.view) {
            ("universal", View::All) => entry.universal,
            ("universal", View::Network) => entry.universal_network,
            // SECURITY: a type score is one number over all evidence. With a published share it is a claim, not a
            // measurement, so the strict view refuses it (CWE-345).
            (_, View::Network) if entry.imported_milli > 0 => {
                return Some(format!("{need}: the score of {model} is partly published by others"));
            }
            (s, _) => entry.types.iter().find(|x| x.signature == s).map(|x| x.score),
        };
        match score {
            None => Some(format!("{need}: {model} has no such score")),
            Some(s) if s < t.min => Some(format!("{need}: {model} has {s}")),
            Some(_) => None,
        }
    }

    fn floors(&self, role: Role) -> &[Floor] {
        self.settings.floors.get(&role).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether `role` asks for a benchmark, so the caller must find out where the model runs.
    pub fn asks_benchmark(&self, role: Role) -> bool {
        self.floors(role).iter().any(|f| matches!(f, Floor::Benchmark(_)))
    }

    /// Decides whether `model` may do the work of `role`.
    ///
    /// # Errors
    /// One sentence per minimum that is not met or can't be checked.
    ///
    /// Security: every doubt is a refusal (CWE-636). A benchmark minimum is never dropped: it is checked here, handed to
    /// a gateway that enforces it, or refused.
    pub fn judge(&self, role: Role, model: &str, place: Place) -> Result<Verdict, Vec<String>> {
        let (mut why, mut ask) = (Vec::new(), None);
        for f in self.floors(role) {
            let Floor::Benchmark(b) = f else {
                why.extend(self.fails(model, f));
                continue;
            };
            match place {
                Place::ThisComputer => why.extend(self.fails(model, f)),
                Place::Gateway if ask.is_none() => ask = Some(json!({"benchmark": b.benchmark, "min": b.min})),
                Place::Gateway => {
                    why.push(format!("{}: a gateway checks one benchmark per request", self.describe(f)));
                }
                Place::Elsewhere => {
                    why.push(format!("{}: this gateway can't check a benchmark minimum", self.describe(f)));
                }
            }
        }
        match (why.is_empty(), ask) {
            (false, _) => Err(why),
            (true, Some(v)) => Ok(Verdict::AskGateway(v)),
            (true, None) => Ok(Verdict::Go),
        }
    }

    /// What the picker shows for `model`. `here` = the active gateway runs models on this computer.
    pub fn view(&self, model: &str, here: bool) -> ModelView {
        let (entry, matched) = self.entry(model);
        let mut types: Vec<TypeView> = entry
            .map(|e| e.types.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|t| TypeView {
                signature: t.signature.clone(),
                title: signature_title(&t.signature),
                score: t.score,
                provisional: t.provisional,
            })
            .collect();
        types.sort_by_key(|t| std::cmp::Reverse(t.score));
        // SECURITY: values measured on this class of computer say nothing about a gateway's nodes, so they are shown
        // only for models that run here (CWE-345).
        let mut rows: Vec<&BenchRow> = if here { self.measured(model).iter().collect() } else { Vec::new() };
        rows.sort_by(|a, b| rank(&a.benchmark).cmp(&rank(&b.benchmark)).then_with(|| a.title.cmp(&b.title)));
        let (mut refused, mut gateway) = (BTreeMap::new(), BTreeMap::new());
        for role in Role::ALL {
            let asks: Vec<String> = self
                .floors(role)
                .iter()
                .filter(|f| !here && matches!(f, Floor::Benchmark(_)))
                .map(|f| self.describe(f))
                .collect();
            let why: Vec<String> = self
                .floors(role)
                .iter()
                .filter(|f| here || matches!(f, Floor::Type(_)))
                .filter_map(|f| self.fails(model, f))
                .collect();
            if !asks.is_empty() {
                gateway.insert(role, asks);
            }
            if !why.is_empty() {
                refused.insert(role, why);
            }
        }
        ModelView {
            model: model.to_string(),
            matched: match &self.scores {
                Err(BenchError::Off) => "off",
                Err(_) => "error",
                Ok(_) => matched,
            },
            entry: entry.map(|e| e.model.clone()),
            name: entry.and_then(|e| e.names.first().cloned()),
            types,
            universal: entry.and_then(|e| e.universal),
            imported_milli: entry.map_or(0, |e| e.imported_milli),
            measured: rows
                .into_iter()
                .map(|r| RowView {
                    benchmark: r.benchmark.clone(),
                    title: r.title.clone(),
                    shown: shown(&r.unit, r.value_micro),
                    hosts: r.hosts,
                    items: r.min_items,
                    newest: r.newest.clone(),
                })
                .collect(),
            refused,
            gateway,
        }
    }

    /// What a floor can be set on with the files loaded now: types first, then benchmarks of any class.
    fn measures(&self) -> Vec<Measure> {
        let mut out = Vec::new();
        if let Ok(f) = &self.scores {
            let mut found: Vec<&str> = f
                .entries
                .iter()
                .flat_map(|e| e.types.iter().map(|t| t.signature.as_str()))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            found.sort_by_key(|s| (*s != "t2t", s.to_string()));
            out.extend(found.into_iter().take(MAX_TYPES).map(|s| Measure {
                kind: "type",
                id: s.to_string(),
                title: signature_title(s),
                unit: "milli".into(),
            }));
            if f.entries.iter().any(|e| e.universal.is_some()) {
                out.push(Measure {
                    kind: "type",
                    id: "universal".into(),
                    title: "Universal Score".into(),
                    unit: "milli".into(),
                });
            }
        }
        if let Ok(f) = &self.hardware {
            let rows: BTreeMap<&str, &BenchRow> = f
                .models
                .values()
                .flat_map(BTreeMap::values)
                .flatten()
                .filter(|r| !r.lower_is_better)
                .map(|r| (r.benchmark.as_str(), r))
                .collect();
            let mut rows: Vec<&BenchRow> = rows.into_values().collect();
            rows.sort_by(|a, b| rank(&a.benchmark).cmp(&rank(&b.benchmark)).then_with(|| a.title.cmp(&b.title)));
            out.extend(rows.into_iter().take(MAX_BENCHMARKS).map(|r| Measure {
                kind: "benchmark",
                id: r.benchmark.clone(),
                title: r.title.clone(),
                unit: r.unit.clone(),
            }));
        }
        out
    }

    /// The settings panel's data.
    pub fn status(&self) -> Status {
        fn file(path: &Option<PathBuf>, ok: Result<(usize, &str), BenchError>) -> FileView {
            let (state, message, models, created_at) = match ok {
                Ok((n, at)) => ("ok", "", n, Some(at.to_string())),
                Err(BenchError::Off) => ("off", BenchError::Off.message(), 0, None),
                Err(e) => ("error", e.message(), 0, None),
            };
            let path = path.as_ref().map(|p| p.to_string_lossy().into_owned());
            FileView { path, state, message, models, created_at }
        }
        let hw = self.hardware.as_ref();
        Status {
            scores: file(
                &self.settings.scores_file,
                self.scores.as_ref().map(|f| (f.entries.len(), f.created_at.as_str())).map_err(|e| *e),
            ),
            hardware: file(
                &self.settings.hardware_file,
                hw.map(|f| (f.models.len(), f.created_at.as_str())).map_err(|e| *e),
            ),
            hardware_class: self.settings.hardware_class.clone(),
            classes: hw.map(|f| f.classes.clone()).unwrap_or_default(),
            admitted_only: hw.is_ok_and(|f| f.admitted_only),
            measures: self.measures(),
            floors: self.settings.floors.clone(),
        }
    }

    /// Entries whose id or a name holds every word of `text`, shortest name first, at most 20.
    pub fn search(&self, text: &str) -> Vec<Hit> {
        let text: String = text.chars().take(200).collect::<String>().to_lowercase();
        let words: Vec<&str> =
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')).filter(|w| !w.is_empty()).collect();
        let Ok(f) = &self.scores else { return Vec::new() };
        if words.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Hit> = f
            .entries
            .iter()
            .filter(|e| {
                let hay = format!("{} {}", e.model, e.names.join(" ")).to_lowercase();
                words.iter().all(|w| hay.contains(w))
            })
            .map(|e| Hit {
                entry: e.model.clone(),
                name: e.names.first().unwrap_or(&e.model).clone(),
                text_score: e.types.iter().find(|t| t.signature == "t2t").map(|t| t.score),
                imported: e.imported_milli > 0,
            })
            .collect();
        out.sort_by(|a, b| {
            let key = |h: &Hit| (h.name.chars().count(), h.name.to_lowercase(), h.entry.clone());
            key(a).cmp(&key(b))
        });
        out.truncate(20);
        out
    }
}

// --- the gateway's side -----------------------------------------------------------------------------------------

/// Whether a gateway entry is a model server on this computer: NEXUS Engine, TandemForge (it offers this computer's
/// models), or a loopback address typed in by hand. A P2P-AI gateway set up here ([`Kind::Local`]) hands its work to
/// nodes, so it is not one.
pub fn runs_here(kind: Kind, url: &str) -> bool {
    match kind {
        Kind::Nexus | Kind::TandemForge => true,
        Kind::Manual => {
            // The host as `gateways::check_url` keeps it: lower case, without user info or path.
            let host = url.split_once("://").map_or("", |(_, r)| r);
            ["127.0.0.1", "localhost", "[::1]"]
                .iter()
                .any(|h| host.strip_prefix(h).is_some_and(|r| r.is_empty() || r.starts_with(':')))
        }
        Kind::Local | Kind::Public => false,
    }
}

/// Finds out who can check a benchmark minimum for the active gateway. `knows` asks the gateway
/// (`Client::knows_min_score`); it is called only when the answer matters.
///
/// Security: a gateway that knows the field always decides itself, also on a loopback address, because its models run
/// on its nodes (CWE-345). An error while asking is an error here, never a guess (CWE-636).
pub fn place_for(kind: Kind, url: &str, knows: impl FnOnce() -> Result<bool, NetError>) -> Result<Place, NetError> {
    if matches!(kind, Kind::Nexus | Kind::TandemForge) {
        return Ok(Place::ThisComputer);
    }
    Ok(match (knows()?, runs_here(kind, url)) {
        (true, _) => Place::Gateway,
        (false, true) => Place::ThisComputer,
        (false, false) => Place::Elsewhere,
    })
}

/// The sentence a gateway that knows `requirements.min_score` answers when the benchmark has no name
/// (nexus-p2p-network `platform_caps.go` + `bench_hosts.go`).
const KNOWS: &str = "invalid requirements: min_score.benchmark is not a known benchmark id";

/// The gateway's refusals about minimum scores, by error code, in the IDE's words.
const REFUSALS: [(&str, &str); 2] = [
    ("min_score_off", "this gateway has minimum benchmark scores switched off, so no model got the message"),
    ("min_score_not_met", "no computer behind this gateway shows a good enough benchmark result for this model"),
];

fn error_part(body: &[u8], part: &str) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    Some(v.get("error")?.get(part)?.as_str()?.to_string())
}

/// Whether a 400 answer to the question in `Client::knows_min_score` proves that the gateway knows the field.
///
/// Security: exactly one fixed sentence counts, so a server that complains about something else is a "no" (CWE-636).
pub fn is_min_score_answer(body: &[u8]) -> bool {
    error_part(body, "message").as_deref() == Some(KNOWS)
}

/// Maps a refused chat to a fixed sentence when the refusal is about a minimum score.
///
/// Security: only the error code is compared; the gateway's text is never shown (CWE-209, CWE-117).
pub fn refusal(body: &[u8]) -> Option<&'static str> {
    let code = error_part(body, "code")?;
    REFUSALS.iter().find(|(c, _)| *c == code).map(|(_, m)| *m)
}
