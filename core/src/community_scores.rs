//! community_scores -- what is known about how good a community item is (row CSH-33 of nexus-engine
//! `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`, NBS-29 of the scoring plan; docs/features/community-panel.md here).
//!
//! Purpose: the item view of the Community panel shows one kind of score per item, the same one NEXUS Desktop shows:
//!   * `model` and `lora`: benchmark scores from the scores file the person chose (`nexus-bench-scores-v1`,
//!     bench_scores.rs), with the share that was published elsewhere, the closest models and, for an adapter that names
//!     its base model, the difference to that base;
//!   * `embodied-pack` and `nxdb-pack`: the replay score of the gateway's embodied commons (`GET /v1/embodied/hub?cid=`);
//!   * everything else: the gateway's count of "It works here" votes (`GET /v1/hub/listings/{cid}/votes`).
//!
//! Inputs and trust boundaries: the manifest was verified by community.rs; the scores file is local derived data; both
//! gateway answers are untrusted and only the gateway's word, which the page says.
//!
//! Security controls:
//!   * CWE-345: a listing finds benchmark scores only by content id (its own, or that of its one file that is no
//!     document), never by the name its publisher chose. Only the base model is looked up by name, and it is labelled as
//!     the base the publisher names.
//!   * CWE-20, CWE-400, CWE-770: counts are whole numbers below a cap, scores are 0 to 1, lists are cut, text is
//!     stripped of control characters; an answer of another shape gives no score, never a guess (CWE-636).
//!   * CWE-918: request paths are built from a checked content id only.
//!
//! Dependencies: serde, serde_json (already used), bench_scores, client, community.

use crate::bench_scores::{signature_title, BenchError, Book, ScoreEntry, ScoresFile};
use crate::client::Client;
use crate::community::{cid_ok, CommunityError, VerifiedManifest};
use serde::Serialize;
use serde_json::Value;

/// Largest believable number of voters; anything above is not a count.
const MAX_COUNT: u64 = 1_000_000_000;
/// Most vote rows shown (one per model the voters used the item with).
const MAX_ROWS: usize = 20;
/// Closest models shown.
const NEAREST: usize = 3;

/// One type score of a model, and the difference to the base model where both have it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TypeRow {
    /// `text to text`.
    pub title: String,
    /// 0 to 1000.
    pub score: u32,
    /// Few benchmarks behind it.
    pub provisional: bool,
    pub versus_base: Option<i64>,
}

/// Another model of the scores file, for comparison.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OtherModel {
    pub name: String,
    pub universal: Option<u32>,
}

/// Benchmark scores of a model or adapter.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Benchmarks {
    pub name: String,
    pub universal: Option<u32>,
    /// From results of the network alone.
    pub universal_network: Option<u32>,
    /// Share of the results that was published elsewhere, thousandths.
    pub imported_milli: u32,
    pub types: Vec<TypeRow>,
    /// The base model the publisher names, when the file has it.
    pub base: Option<OtherModel>,
    /// Models with the closest Universal Score.
    pub nearest: Vec<OtherModel>,
    pub created_at: String,
}

/// Replay score of a pack, as the gateway's commons reports it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Replays {
    /// 0 to 100.
    pub percent: u32,
    pub ok: u64,
    pub fail: u64,
    pub reporters: u64,
    /// The commons warns that the pack fails on a newer version of the app.
    pub warning: bool,
}

/// Votes for an item, alone or together with one model.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Votes {
    /// What the voters used it with; `None` = the item itself.
    pub with: Option<String>,
    pub works: u64,
    pub broken: u64,
}

/// The scores of one item. At most one part is filled; `state` says which, or why there is none.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ItemScores {
    /// `benchmarks`, `replays`, `votes`; or `no_file`, `bad_file`, `none`.
    pub state: &'static str,
    pub benchmarks: Option<Benchmarks>,
    pub replays: Option<Replays>,
    pub votes: Vec<Votes>,
}

impl ItemScores {
    fn only(state: &'static str) -> ItemScores {
        ItemScores { state, benchmarks: None, replays: None, votes: Vec::new() }
    }
}

/// Where the score of a kind comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Benchmarks,
    Replays,
    Votes,
}

/// The one source of a kind. Packs take no votes: a second, unmeasured number beside the replays would mislead
/// (CSH-37).
pub fn source(kind: &str) -> Source {
    match kind {
        "model" | "lora" => Source::Benchmarks,
        "embodied-pack" | "nxdb-pack" => Source::Replays,
        _ => Source::Votes,
    }
}

fn is_doc(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or("");
    [".md", ".txt"].iter().any(|e| name.ends_with(e)) || ["license", "licence", "notice"].contains(&stem)
}

/// The content id of the one file a package is about: its only file, or its only file that is neither a document nor a
/// record under `evidence/`. Same rule as `scored_file` of nexus-share's index.
///
/// Security: with a second weights file, a config or a tokenizer there is no such file, because a score of one file
/// would then not be about everything in the package (CWE-345).
pub(crate) fn one_file(m: &VerifiedManifest) -> Option<&str> {
    let mut l = m.files.iter().filter(|f| m.files.len() == 1 || !(is_doc(&f.path) || f.path.starts_with("evidence/")));
    match (l.next(), l.next()) {
        (Some(f), None) => f.cid.as_deref(),
        _ => None,
    }
}

fn other(e: &ScoreEntry) -> OtherModel {
    OtherModel { name: e.names.first().unwrap_or(&e.model).clone(), universal: e.universal }
}

fn nearest(f: &ScoresFile, me: &ScoreEntry) -> Vec<OtherModel> {
    let Some(mine) = me.universal else { return Vec::new() };
    let mut l: Vec<(u32, &ScoreEntry)> = f
        .entries()
        .iter()
        .filter(|e| e.model != me.model)
        .filter_map(|e| e.universal.map(|u| (u.abs_diff(mine), e)))
        .collect();
    l.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.model.cmp(&b.1.model)));
    l.into_iter().take(NEAREST).map(|(_, e)| other(e)).collect()
}

/// Benchmark scores of a `model` or `lora` listing from the person's scores file.
pub fn benchmarks(book: &Book, m: &VerifiedManifest) -> ItemScores {
    let f = match book.scores() {
        Ok(f) => f,
        Err(BenchError::Off) => return ItemScores::only("no_file"),
        Err(_) => return ItemScores::only("bad_file"),
    };
    // SECURITY: by content id only; a publisher can call its package anything (CWE-345).
    let Some(e) = f.by_id(&m.cid).or_else(|| one_file(m).and_then(|c| f.by_id(c))) else {
        return ItemScores::only("none");
    };
    let base = m.base_name.as_deref().and_then(|n| f.by_name(n)).filter(|b| b.model != e.model);
    let mut types: Vec<TypeRow> = e
        .types
        .iter()
        .map(|t| TypeRow {
            title: signature_title(&t.signature),
            score: t.score,
            provisional: t.provisional,
            versus_base: base
                .and_then(|b| b.types.iter().find(|x| x.signature == t.signature))
                .map(|x| i64::from(t.score) - i64::from(x.score)),
        })
        .collect();
    types.sort_by_key(|t| std::cmp::Reverse(t.score));
    ItemScores {
        benchmarks: Some(Benchmarks {
            name: other(e).name,
            universal: e.universal,
            universal_network: e.universal_network,
            imported_milli: e.imported_milli,
            types,
            base: base.map(other),
            nearest: nearest(f, e),
            created_at: f.created_at.clone(),
        }),
        ..ItemScores::only("benchmarks")
    }
}

/// Characters a row may show: no control characters and no marks that turn the reading direction, which could make a
/// model's name swallow the numbers beside it (CWE-451).
pub(crate) fn shown(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn count(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64).filter(|n| *n <= MAX_COUNT)
}

/// Reads `GET /v1/embodied/hub?cid=`. A row about another item, or with a value out of range, counts for nothing.
pub fn parse_replays(v: &Value, cid: &str) -> ItemScores {
    let row = v.get("data").and_then(Value::as_array).and_then(|a| {
        a.iter().take(200).find(|r| r.get("cid").and_then(Value::as_str) == Some(cid)).and_then(|r| r.get("pack"))
    });
    let read = |p: &Value| {
        let score = p.get("score")?.as_f64().filter(|s| (0.0..=1.0).contains(s))?;
        Some(Replays {
            percent: (score * 100.0).round() as u32,
            ok: count(p.get("ok_votes"))?,
            fail: count(p.get("fail_votes"))?,
            reporters: count(p.get("reporters"))?,
            warning: p.get("warning")?.as_bool()?,
        })
    };
    match row.and_then(read) {
        // A pack nobody replayed has the score 0; that is "no score yet", not "bad".
        Some(r) if r.ok + r.fail > 0 => ItemScores { replays: Some(r), ..ItemScores::only("replays") },
        _ => ItemScores::only("none"),
    }
}

/// Reads the tally of `GET /v1/hub/listings/{cid}/votes`.
pub fn parse_votes(v: &Value) -> ItemScores {
    let rows = v.get("tally").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let votes: Vec<Votes> = rows
        .iter()
        .take(MAX_ROWS)
        .filter_map(|r| {
            let with = match r.get("with") {
                None | Some(Value::Null) => None,
                Some(w) => Some(w.as_str()?.chars().filter(|c| shown(*c)).take(200).collect()),
            };
            Some(Votes { with, works: count(r.get("works"))?, broken: count(r.get("broken"))? })
        })
        .filter(|r| r.works + r.broken > 0)
        .collect();
    if votes.is_empty() {
        return ItemScores::only("none");
    }
    ItemScores { votes, ..ItemScores::only("votes") }
}

/// Asks the gateway for the replay score of a pack or the votes for another kind.
///
/// # Errors
/// `BadRequest` for a bad content id, `Network` when the gateway does not answer or knows no such route.
pub fn from_gateway(client: &Client, m: &VerifiedManifest) -> Result<ItemScores, CommunityError> {
    // SECURITY: the content id is the only part of the path that varies (CWE-918).
    if !cid_ok(&m.cid) {
        return Err(CommunityError::BadRequest("not a manifest content id"));
    }
    Ok(match source(&m.kind) {
        Source::Replays => parse_replays(&client.api("GET", &format!("/v1/embodied/hub?cid={}", m.cid), None)?, &m.cid),
        _ => parse_votes(&client.api("GET", &format!("/v1/hub/listings/{}/votes", m.cid), None)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_scores::{BenchStore, FileKind};
    use crate::community::ManifestFile;
    use serde_json::json;

    fn cid(c: char) -> String {
        format!("b{}", c.to_string().repeat(58))
    }

    fn item(kind: &str, files: &[(&str, char)]) -> VerifiedManifest {
        VerifiedManifest {
            cid: cid('m'),
            kind: kind.into(),
            name: "x".into(),
            version: "1".into(),
            title: "Best Model".into(),
            summary: String::new(),
            licence: String::new(),
            publisher: String::new(),
            hybrid: false,
            pq_checked: false,
            contains_scripts: false,
            mature: false,
            pointer_only: false,
            files: files
                .iter()
                .map(|(p, c)| ManifestFile { path: (*p).into(), bytes: 1, sha256: String::new(), cid: Some(cid(*c)) })
                .collect(),
            readme: None,
            base_name: None,
        }
    }

    /// A scores file in a private folder, opened the way the app does.
    fn book(tag: &str, models: Value) -> Book {
        let d = std::env::temp_dir().join(format!("ide-csh33-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("scores.json");
        let f = json!({"format": "nexus-bench-scores-v1", "scoring_version": "nbs-score-v1",
            "created_at": "2026-12-26T00:00:00Z", "models": models});
        std::fs::write(&p, f.to_string()).unwrap();
        let s = BenchStore::new(&d);
        s.set_file(FileKind::Scores, Some(p)).unwrap();
        let b = s.book().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        b
    }

    fn row(id: &str, name: &str, score: u32) -> Value {
        json!({"model": id, "names": [name], "quality_milli": score, "breadth_milli": 500, "imported_milli": 250,
            "benchmarks": 4, "universal": score,
            "types": [{"signature": "t2t", "score": score, "coverage_milli": 500, "provisional": false}]})
    }

    #[test]
    fn a_model_is_found_by_content_id_only() {
        let b = book("id", json!([row(&cid('f'), "Real", 600), row(&cid('g'), "Best Model", 990)]));
        let got = benchmarks(&b, &item("model", &[("model.gguf", 'f'), ("LICENSE", 'h'), ("README.md", 'i')]));
        let s = got.benchmarks.unwrap();
        assert_eq!((got.state, s.name.as_str(), s.universal, s.imported_milli), ("benchmarks", "Real", Some(600), 250));
        assert_eq!(s.nearest, vec![OtherModel { name: "Best Model".into(), universal: Some(990) }]);
        // SECURITY: a package that only calls itself like a scored model gets no score (CWE-345).
        assert_eq!(benchmarks(&b, &item("model", &[("model.gguf", 'z')])).state, "none");
        // Two content files: a score of one of them is not a score of the package.
        assert_eq!(benchmarks(&b, &item("model", &[("model.gguf", 'f'), ("config.json", 'h')])).state, "none");
    }

    #[test]
    fn an_adapter_is_compared_with_the_base_it_names() {
        let b = book("base", json!([row(&cid('f'), "Tuned", 640), row(&cid('g'), "Qwen2.5 0.5B", 600)]));
        let mut m = item("lora", &[("adapter.nxu", 'f'), ("evidence/a.json", 'h')]);
        m.base_name = Some("Qwen2.5 0.5B".into());
        let s = benchmarks(&b, &m).benchmarks.unwrap();
        assert_eq!(s.types[0].versus_base, Some(40));
        assert_eq!(s.base.unwrap().universal, Some(600));
        m.base_name = Some("unknown".into());
        assert_eq!(benchmarks(&b, &m).benchmarks.unwrap().types[0].versus_base, None);
    }

    #[test]
    fn no_file_is_said_plainly() {
        let d = std::env::temp_dir().join(format!("ide-csh33-off-{}", std::process::id()));
        let b = BenchStore::new(&d).book().unwrap();
        assert_eq!(benchmarks(&b, &item("model", &[])).state, "no_file");
    }

    #[test]
    fn replay_answers_are_checked() {
        let pack = |score: Value, ok: Value| {
            json!({"data": [{"cid": cid('m'), "pack": {"score": score, "ok_votes": ok, "fail_votes": 1,
                "reporters": 3, "warning": true}}]})
        };
        let r = parse_replays(&pack(json!(0.814), json!(9)), &cid('m')).replays.unwrap();
        assert_eq!((r.percent, r.ok, r.fail, r.reporters, r.warning), (81, 9, 1, 3, true));
        // Another item's row, a score out of range, a negative count and an empty answer give no score.
        assert_eq!(parse_replays(&pack(json!(0.8), json!(9)), &cid('n')).state, "none");
        assert_eq!(parse_replays(&pack(json!(7), json!(9)), &cid('m')).state, "none");
        assert_eq!(parse_replays(&pack(json!(0.8), json!(-9)), &cid('m')).state, "none");
        assert_eq!(parse_replays(&json!({"data": []}), &cid('m')).state, "none");
    }

    #[test]
    fn vote_answers_are_checked() {
        let v = parse_votes(&json!({"tally": [
            {"with": null, "works": 5, "broken": 1, "score": 0.4},
            {"with": "qwen\u{202e}\n", "works": 2, "broken": 0, "score": 0.3},
            {"with": 7, "works": 2, "broken": 0},
            {"with": "x", "works": 1.5, "broken": 0},
            {"with": "y", "works": 0, "broken": 0}]}));
        assert_eq!(v.state, "votes");
        assert_eq!(v.votes.len(), 2);
        assert_eq!((v.votes[0].with.as_deref(), v.votes[0].works, v.votes[0].broken), (None, 5, 1));
        assert_eq!(v.votes[1].with.as_deref(), Some("qwen"));
        assert_eq!(parse_votes(&json!({"tally": "lots"})).state, "none");
        let many: Vec<Value> = (0..500).map(|i| json!({"with": i.to_string(), "works": 1, "broken": 0})).collect();
        assert_eq!(parse_votes(&json!({ "tally": many })).votes.len(), MAX_ROWS);
    }

    #[test]
    fn each_kind_has_one_source() {
        assert_eq!(source("model"), Source::Benchmarks);
        assert_eq!(source("nxdb-pack"), Source::Replays);
        assert_eq!(source("skill"), Source::Votes);
    }
}
