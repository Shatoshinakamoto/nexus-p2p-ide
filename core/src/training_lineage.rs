//! training_lineage -- who taught a community item, and who measured it again (row DST-11 of nexus-engine
//! `docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md`; docs/features/community-panel.md here).
//!
//! Purpose: an adapter in the Community panel can come from a lesson in which one model taught another. nexus-engine
//! keeps signed records of that: the plan (which model teaches which, and by how much it was better), the result
//! (what the lesson did), checks of other peers, and benchmarks without and with the adapter. A gateway with the
//! training board carries them (`GET /v1/training/records`, nexus-p2p-network). This module finds the records of one
//! package and reads them. It only reads: the IDE neither trains nor signs.
//!
//! Inputs and trust boundaries: the manifest was verified by community.rs. The gateway's list and the records are
//! untrusted. The list only says where to look; everything shown comes from the signed records.
//!
//! Security controls:
//!   * CWE-345 / CWE-347 / NIST AU-10: a record must hash to the content id it was asked by, carry a valid signature for
//!     its own kind, and name this package's file, this result or this plan. Half of a hybrid signature (Ed25519) is
//!     checked here, as for manifests.
//!   * Anybody can sign a record about any file. So every lesson names its signer and says whether that is the key that
//!     published the package, and only other keys count as checks.
//!   * CWE-20, CWE-400: allow-listed fields, whole numbers, 64 KiB per record, at most 5 pages of the list, 3 lessons
//!     and 40 further records. CWE-451: no control characters and no marks that turn the reading direction in names.
//!   * CWE-918: request paths are built from fixed words and checked content ids.
//!
//! Dependencies: serde, serde_json (already used), client, community, community_scores.

use crate::client::{Client, NetError};
use crate::community::{canonical, cid_of, cid_ok, plain, verify_sig, CommunityError, VerifiedManifest};
use crate::community_scores::{one_file, shown};
use crate::gwapi::code_message;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const PLAN: &str = "nexus-distil-plan-v1";
const RESULT: &str = "nexus-distil-result-v1";
const CHECK: &str = "nexus-distil-check-v1";
const EFFECT: &str = "nexus-distil-effect-v1";
/// Largest record (nexus-distil MAX_RECORD).
const MAX_RECORD: usize = 64 * 1024;
/// Most pages read of one kind (200 summaries each).
const MAX_PAGES: usize = 5;
/// Most lessons shown for one file.
const MAX_LESSONS: usize = 3;
/// Most checks and most effects read for one lesson.
const MAX_OPINIONS: usize = 10;
/// First whole number other JSON readers may change.
const MAX_INT: i64 = 1 << 53;

/// One lesson that made the file, as its signer wrote it down.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Lesson {
    /// Ed25519 key that signed the result.
    pub signer: String,
    /// That key also published the package.
    pub by_publisher: bool,
    pub created_at: String,
    /// The plan could be read; without it the names of the models are not known.
    pub plan: Option<Pair>,
    /// Mean loss on the held-out rows, millionths.
    pub loss_before_micro: i64,
    pub loss_after_micro: i64,
    pub answers: Option<AnswerCount>,
    /// Other keys that measured the lesson again, by what they found.
    pub agree: usize,
    pub disagree: usize,
    /// Skills that were benchmarked without and with the adapter.
    pub effects: Vec<EffectRow>,
}

/// Which model taught which, and why.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Pair {
    pub teacher: String,
    pub student: String,
    /// The skill the teacher was better at.
    pub axis: String,
    /// By how much, millionths of the score.
    pub gain_micro: i64,
    /// Benchmark questions behind that.
    pub items: i64,
    /// Every score was confirmed by a second producer.
    pub network: bool,
    /// 1 when the teacher was not taught by another model itself.
    pub generation: i64,
}

/// Right answers on held-out questions.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AnswerCount {
    pub n: i64,
    pub before: i64,
    pub after: i64,
    /// `better`, `worse`, `no_clear_difference`, or `counts_only` when the record does not say which rows changed.
    pub verdict: &'static str,
}

/// One skill in benchmarks without and with the adapter.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EffectRow {
    pub signer: String,
    pub axis: String,
    /// `better`, `worse` or `no_clear_difference`.
    pub change: String,
    pub items: i64,
    /// This is the skill the lesson was about.
    pub taught: bool,
}

/// What is known about where an item comes from.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Lineage {
    /// `found`; `none` = no record about this file; `no_board` = the gateway keeps no such records; `not_one_file` = the
    /// package has no single weights file a record could be about.
    pub state: &'static str,
    pub lessons: Vec<Lesson>,
}

impl Lineage {
    fn empty(state: &'static str) -> Lineage {
        Lineage { state, lessons: Vec::new() }
    }
}

/// Reads one path of the gateway's API. A closure, so that tests need no server.
type Get<'a> = &'a dyn Fn(&str) -> Result<Value, NetError>;

/// A record after its content id, signature and kind were checked.
struct Record {
    signer: String,
    created_at: String,
    body: Value,
}

fn int(v: Option<&Value>, low: i64) -> Option<i64> {
    v.and_then(Value::as_i64).filter(|n| (low..MAX_INT).contains(n))
}

fn cid_in(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).filter(|c| cid_ok(c)).map(str::to_string)
}

/// A name out of a record, safe to show in a line with other text.
fn name(v: Option<&Value>, max: usize) -> String {
    plain(v, max).chars().filter(|c| shown(*c)).collect()
}

/// Checks a record against the content id it was asked by, its kind and its signature. `None` = it does not count.
///
/// Security: records are canonical JSON, so writing the parsed value again gives the signed bytes; any other text has
/// another content id (CWE-345). The kind is the signature's domain, so one kind never passes as another (CWE-347).
fn open(v: &Value, cid: &str, kind: &str) -> Option<Record> {
    let text = canonical(v).ok()?;
    if text.len() > MAX_RECORD || cid_of(text.as_bytes()) != cid {
        return None;
    }
    let o = v.as_object()?;
    if o.len() != 4 || o.get("format").and_then(Value::as_str) != Some(kind) {
        return None;
    }
    let (signer, _) = verify_sig(o, kind).ok()?;
    let created_at = o.get("chain")?.get("created_at")?.as_str()?;
    if created_at.len() != 20 || !created_at.bytes().all(|b| b.is_ascii_digit() || b"-:TZ".contains(&b)) {
        return None;
    }
    Some(Record { signer, created_at: created_at.to_string(), body: o.get("body")?.clone() })
}

/// The gateway says that there is no such page or record, in either of the ways its error can arrive (gwapi.rs).
fn absent(e: NetError) -> bool {
    matches!(e, NetError::NotOffered | NetError::Status(404))
        || Some(e) == code_message("not_found").map(NetError::Gateway)
}

fn fetch(get: Get, cid: &str, kind: &str) -> Result<Option<Record>, NetError> {
    match get(&format!("/v1/training/records/{cid}")) {
        Ok(v) => Ok(open(&v, cid, kind)),
        // One record that is gone does not hide the others.
        Err(e) if absent(e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Content ids of the records of `kind` whose summary names `value` under `key`, oldest first.
fn find(get: Get, kind: &str, key: &str, value: &str, max: usize) -> Result<Vec<String>, NetError> {
    let (mut out, mut after) = (Vec::new(), 0);
    for _ in 0..MAX_PAGES {
        let page = get(&format!("/v1/training/records?kind={kind}&limit=200&after={after}"))?;
        for row in page.get("data").and_then(Value::as_array).into_iter().flatten().take(200) {
            if row.get(key).and_then(Value::as_str) == Some(value) {
                out.extend(cid_in(row, "cid"));
            }
        }
        // A gateway that repeats a page would keep this going for nothing.
        let next = int(page.get("next"), 0).unwrap_or(0);
        if out.len() >= max || next <= after || page.get("more").and_then(Value::as_bool) != Some(true) {
            break;
        }
        after = next;
    }
    out.truncate(max);
    Ok(out)
}

/// What the change in answers means, by the rule of nexus-distil (answers.rs): better needs 100 questions, 6 changed
/// ones, 2 % more right answers and a difference that is not chance (Wilson 95 % bound, in whole numbers).
fn verdict(wins: i64, losses: i64, n: i64) -> &'static str {
    let clearly = |a: i64, b: i64| {
        let (d, sum) = (i128::from(a - b), i128::from(a) + i128::from(b));
        d > 0 && d * d * 10_000 > 38_416 * sum
    };
    if clearly(losses, wins) {
        "worse"
    } else if clearly(wins, losses) && n >= 100 && wins + losses >= 6 && (wins - losses) * 50 >= n {
        "better"
    } else {
        "no_clear_difference"
    }
}

fn answers(v: Option<&Value>) -> Option<AnswerCount> {
    let v = v?;
    let (n, before, after) = (int(v.get("n"), 1)?, int(v.get("before"), 0)?, int(v.get("after"), 0)?);
    if before > n || after > n {
        return None;
    }
    let verdict = match (int(v.get("wins"), 0), int(v.get("losses"), 0)) {
        // The changed rows must explain the two counts; anything else is not a count of the same questions.
        (Some(w), Some(l)) if before + w == after + l && w <= after && l <= before => verdict(w, l, n),
        (None, None) => "counts_only",
        _ => return None,
    };
    Some(AnswerCount { n, before, after, verdict })
}

fn pair(body: &Value) -> Option<Pair> {
    let model = |k: &str| Some(name(body.get(k)?.get("name"), 200)).filter(|n| !n.is_empty());
    Some(Pair {
        teacher: model("teacher")?,
        student: model("student")?,
        axis: name(body.get("axis"), 64),
        gain_micro: int(body.get("gain_micro"), -1_000_000)?,
        items: int(body.get("items"), 1)?,
        network: body.get("reach").and_then(Value::as_str) == Some("network"),
        generation: int(body.get("generation"), 1)?,
    })
}

/// Checks by other keys: the newest word of each key counts once.
fn opinions(get: Get, result: &str, trainer: &str) -> Result<(usize, usize), NetError> {
    let mut last: BTreeMap<String, bool> = BTreeMap::new();
    for cid in find(get, CHECK, "result", result, MAX_OPINIONS)? {
        let Some(r) = fetch(get, &cid, CHECK)? else { continue };
        // SECURITY: nobody confirms their own lesson (CWE-345).
        if r.signer == trainer || cid_in(&r.body, "result_cid").as_deref() != Some(result) {
            continue;
        }
        if let Some(agrees) = r.body.get("agrees").and_then(Value::as_bool) {
            last.insert(r.signer, agrees);
        }
    }
    let agree = last.values().filter(|a| **a).count();
    Ok((agree, last.len() - agree))
}

fn effects(get: Get, adapter: &str) -> Result<Vec<EffectRow>, NetError> {
    let (mut out, mut seen) = (Vec::new(), BTreeSet::new());
    for cid in find(get, EFFECT, "adapter", adapter, MAX_OPINIONS)? {
        let Some(r) = fetch(get, &cid, EFFECT)? else { continue };
        if cid_in(&r.body, "adapter_cid").as_deref() != Some(adapter) {
            continue;
        }
        let others = r.body.get("others").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let rows = r.body.get("taught").into_iter().map(|t| (t, true));
        for (row, taught) in rows.chain(others.iter().take(20).map(|o| (o, false))) {
            let (axis, change) = (name(row.get("axis"), 64), plain(row.get("change"), 32));
            let Some(items) = int(row.get("items"), 1) else { continue };
            if !["better", "worse", "no_clear_difference"].contains(&change.as_str())
                || !seen.insert((r.signer.clone(), axis.clone()))
            {
                continue;
            }
            out.push(EffectRow { signer: r.signer.clone(), axis, change, items, taught });
        }
    }
    Ok(out)
}

fn trace(get: Get, m: &VerifiedManifest) -> Result<Lineage, NetError> {
    // SECURITY: records are about one file by its content id, never about a name the publisher chose (CWE-345).
    let Some(file) = one_file(m).filter(|c| cid_ok(c)) else {
        return Ok(Lineage::empty("not_one_file"));
    };
    let results = match find(get, RESULT, "adapter", file, MAX_LESSONS) {
        Ok(r) => r,
        Err(e) if absent(e) => return Ok(Lineage::empty("no_board")),
        Err(e) => return Err(e),
    };
    let mut lessons = Vec::new();
    for cid in results {
        let Some(r) = fetch(get, &cid, RESULT)? else { continue };
        let Some(run) = r.body.get("run") else { continue };
        let losses = (int(run.get("loss_before_micro"), 0), int(run.get("loss_after_micro"), 0));
        let (Some(loss_before_micro), Some(loss_after_micro)) = losses else { continue };
        if cid_in(run, "adapter_cid").as_deref() != Some(file) {
            continue;
        }
        let plan = match cid_in(&r.body, "plan_cid") {
            Some(p) => fetch(get, &p, PLAN)?.and_then(|p| pair(&p.body)),
            None => None,
        };
        let (agree, disagree) = opinions(get, &cid, &r.signer)?;
        lessons.push(Lesson {
            by_publisher: r.signer == m.publisher,
            signer: r.signer,
            created_at: r.created_at,
            plan,
            loss_before_micro,
            loss_after_micro,
            answers: answers(run.get("answers")),
            agree,
            disagree,
            effects: Vec::new(),
        });
    }
    if lessons.is_empty() {
        return Ok(Lineage::empty("none"));
    }
    // Benchmarks are about the file, not about one lesson: they stand with the first.
    lessons[0].effects = effects(get, file)?;
    Ok(Lineage { state: "found", lessons })
}

/// The lessons that made the file of a `model` or `lora` listing, from the active gateway's training board.
///
/// # Errors
/// `Network` when the gateway does not answer. A gateway without a training board is no error (`no_board`).
pub fn lineage(client: &Client, m: &VerifiedManifest) -> Result<Lineage, CommunityError> {
    Ok(trace(&|path| client.api("GET", path, None), m)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::community::ManifestFile;
    use serde_json::json;
    use std::cell::RefCell;

    // Signed by the Rust nexus-distil (copied from nexus-p2p-network P2P-AI-Nodes/Go/sharepkg/testdata/distil-*.json).
    const PLAN_V: &str = include_str!("../tests/vectors/training-plan.json");
    const RESULT_V: &str = include_str!("../tests/vectors/training-result.json");
    const CHECK_V: &str = include_str!("../tests/vectors/training-check.json");
    const EFFECT_V: &str = include_str!("../tests/vectors/training-effect.json");
    const HYBRID_V: &str = include_str!("../tests/vectors/training-plan-hybrid.json");

    fn id(text: &str) -> String {
        cid_of(text.trim().as_bytes())
    }

    fn adapter() -> String {
        cid_of(b"adapter")
    }

    fn item(files: &[(&str, String)]) -> VerifiedManifest {
        VerifiedManifest {
            cid: cid_of(b"manifest"),
            kind: "lora".into(),
            name: "x".into(),
            version: "1".into(),
            title: String::new(),
            summary: String::new(),
            licence: String::new(),
            publisher: "ab".repeat(32),
            hybrid: false,
            pq_checked: false,
            contains_scripts: false,
            mature: false,
            pointer_only: false,
            files: files
                .iter()
                .map(|(p, c)| ManifestFile { path: (*p).into(), bytes: 1, sha256: String::new(), cid: Some(c.clone()) })
                .collect(),
            readme: None,
            base_name: None,
        }
    }

    /// A training board: summaries per kind, records by content id.
    struct Board {
        rows: Vec<(&'static str, Value)>,
        records: BTreeMap<String, Value>,
        asked: RefCell<Vec<String>>,
    }

    impl Board {
        fn full() -> Board {
            let mut records = BTreeMap::new();
            for t in [PLAN_V, RESULT_V, CHECK_V, EFFECT_V] {
                records.insert(id(t), serde_json::from_str(t).unwrap());
            }
            Board {
                rows: vec![
                    (RESULT, json!({"cid": id(RESULT_V), "adapter": adapter()})),
                    (CHECK, json!({"cid": id(CHECK_V), "result": id(RESULT_V)})),
                    (EFFECT, json!({"cid": id(EFFECT_V), "adapter": adapter()})),
                ],
                records,
                asked: RefCell::new(Vec::new()),
            }
        }

        fn get(&self, path: &str) -> Result<Value, NetError> {
            self.asked.borrow_mut().push(path.to_string());
            if let Some(q) = path.strip_prefix("/v1/training/records?kind=") {
                let kind = q.split('&').next().unwrap();
                let data: Vec<&Value> = self.rows.iter().filter(|r| r.0 == kind).map(|r| &r.1).collect();
                return Ok(json!({"data": data, "next": 7, "more": false}));
            }
            let cid = path.strip_prefix("/v1/training/records/").unwrap();
            self.records.get(cid).cloned().ok_or(NetError::Status(404))
        }

        fn trace(&self) -> Lineage {
            trace(&|p| self.get(p), &item(&[("adapter.nxu", adapter()), ("README.md", cid_of(b"r"))])).unwrap()
        }
    }

    #[test]
    fn a_lesson_is_read_from_its_signed_records() {
        let l = Board::full().trace();
        assert_eq!((l.state, l.lessons.len()), ("found", 1));
        let s = &l.lessons[0];
        let p = s.plan.as_ref().unwrap();
        assert_eq!((p.teacher.as_str(), p.student.as_str(), p.axis.as_str()), ("good", "weak", "math"));
        assert_eq!((p.gain_micro, p.items, p.network, p.generation), (300_000, 400, false, 1));
        assert_eq!((s.loss_before_micro, s.loss_after_micro, s.by_publisher), (2_000_000, 1_500_000, false));
        let a = s.answers.as_ref().unwrap();
        assert_eq!((a.n, a.before, a.after, a.verdict), (20, 5, 9, "counts_only"));
        assert_eq!((s.agree, s.disagree), (1, 0));
        let skills: Vec<_> = s.effects.iter().map(|e| (e.axis.as_str(), e.change.as_str(), e.taught)).collect();
        assert_eq!(skills, [("math", "better", true), ("reasoning", "no_clear_difference", false)]);
    }

    #[test]
    fn the_publisher_of_the_package_is_recognised() {
        let b = Board::full();
        let mut m = item(&[("adapter.nxu", adapter())]);
        m.publisher = b.trace().lessons[0].signer.clone();
        assert!(trace(&|p| b.get(p), &m).unwrap().lessons[0].by_publisher);
    }

    // SECURITY: the gateway's list is only a hint. What it says about a record counts for nothing (CWE-345).
    #[test]
    fn a_record_that_is_changed_or_about_something_else_does_not_count() {
        let mut b = Board::full();
        b.records.get_mut(&id(RESULT_V)).unwrap()["body"]["run"]["loss_after_micro"] = json!(1);
        assert_eq!(b.trace().state, "none");
        // A changed plan leaves the lesson, without names.
        let mut b = Board::full();
        b.records.get_mut(&id(PLAN_V)).unwrap()["body"]["teacher"]["name"] = json!("famous model");
        assert_eq!(b.trace().lessons[0].plan, None);
        // The list calls another file's lesson ours; the signed record names its real file.
        let b =
            Board { rows: vec![(RESULT, json!({"cid": id(RESULT_V), "adapter": cid_of(b"other")}))], ..Board::full() };
        let other = item(&[("adapter.nxu", cid_of(b"other"))]);
        assert_eq!(trace(&|p| b.get(p), &other).unwrap().state, "none");
        // A record of another kind under the asked id.
        let v: Value = serde_json::from_str(CHECK_V).unwrap();
        assert!(open(&v, &id(CHECK_V), CHECK).is_some());
        assert!(open(&v, &id(CHECK_V), RESULT).is_none());
        // The Ed25519 half of a hybrid record is bound to its kind.
        let h: Value = serde_json::from_str(HYBRID_V).unwrap();
        assert!(open(&h, &id(HYBRID_V), PLAN).is_some());
        let mut stripped = h.clone();
        stripped["sig"].as_object_mut().unwrap().retain(|k, _| !k.starts_with("pq_"));
        let again = cid_of(canonical(&stripped).unwrap().as_bytes());
        assert!(open(&stripped, &again, PLAN).is_none());
    }

    #[test]
    fn what_a_gateway_lacks_is_said_plainly() {
        let m = item(&[("adapter.nxu", adapter())]);
        // A gateway whose board is off answers 404, with or without an error code in the body.
        for body in [&br#"{"error":{"code":"not_found","message":"x"}}"#[..], b"", b"404 page not found"] {
            let e = crate::gwapi::answer_error(404, body);
            assert_eq!(trace(&|_| Err(e), &m).unwrap().state, "no_board");
        }
        assert_eq!(trace(&|_| Err(NetError::Timeout), &m), Err(NetError::Timeout));
        assert_eq!(trace(&|_| Ok(json!({"data": "x"})), &m).unwrap().state, "none");
        let two = item(&[("a.gguf", adapter()), ("b.gguf", cid_of(b"b"))]);
        assert_eq!(trace(&|_| panic!("nothing to ask"), &two).unwrap().state, "not_one_file");
    }

    #[test]
    fn an_endless_list_ends_and_paths_are_built_here() {
        let asked = RefCell::new(Vec::new());
        let get = |p: &str| {
            asked.borrow_mut().push(p.to_string());
            let n = asked.borrow().len();
            Ok(json!({"data": [{"cid": "../../v1/keys", "adapter": adapter()}], "next": n, "more": true}))
        };
        assert_eq!(trace(&get, &item(&[("a.nxu", adapter())])).unwrap().state, "none");
        assert_eq!(asked.borrow().len(), MAX_PAGES);
        assert!(asked.borrow().iter().all(|p| p.starts_with("/v1/training/records?kind=nexus-distil-result-v1&")));
    }

    #[test]
    fn answers_are_judged_as_nexus_distil_does() {
        assert_eq!(verdict(4, 0, 200), "no_clear_difference"); // 4 changed answers are too few to say better
        assert_eq!(verdict(0, 4, 20), "worse");
        assert_eq!(verdict(0, 3, 12), "no_clear_difference");
        assert_eq!(verdict(337, 288, 2000), "no_clear_difference"); // exactly on the bound
        assert_eq!(verdict(30, 10, 400), "better");
        assert_eq!(answers(Some(&json!({"n": 10, "before": 5, "after": 9, "wins": 1, "losses": 0}))), None);
        assert_eq!(answers(Some(&json!({"n": 10, "before": 11, "after": 9}))), None);
    }
}
