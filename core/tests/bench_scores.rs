//! Benchmark scores and minimum scores per kind of work (NBS-51, docs/features/benchmark-scores.md).
//!
//! Purpose: tests `p2p_ide_core::bench_scores` through its public functions, with two real export files from
//! nexus-engine's `nexus-bench` (`vectors/bench-scores-v1.json`: a measured Qwen2.5-0.5B; `bench-hardware-v1.json`: the
//! file the engine's own tests pin) and a small scripted gateway on 127.0.0.1.
//!
//! What the security tests show: damaged, oversized, doubled, linked and relative files are refused as a whole; a
//! model without a known score never passes a minimum; published claims don't pass the strict view; damaged settings are
//! an error and never "no minimum"; a refused send reaches no server; a benchmark minimum is handed only to a gateway
//! that was seen to understand it (CWE-20, CWE-59, CWE-345, CWE-636).
//!
//! No network beyond 127.0.0.1, no key, no model. The last test is ignored: it needs a real gateway, node and model,
//! which `scripts/min_score_e2e.sh` starts. Dependencies: serde_json and the core crate.

use p2p_ide_core::bench_scores::{
    check_floors, is_min_score_answer, name_key, parse_hardware, parse_scores, place_for, refusal, runs_here,
    signature_title, BenchError, BenchStore, BenchmarkFloor, FileKind, Floor, Place, Role, TypeFloor, Verdict, View,
    MAX_FILE, SCORES_FORMAT,
};
use p2p_ide_core::client::{Client, Msg, NetError};
use p2p_ide_core::gateways::{Gateway, Kind};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SCORES: &str = include_str!("vectors/bench-scores-v1.json");
const HARDWARE: &str = include_str!("vectors/bench-hardware-v1.json");
/// Qwen2.5-0.5B-Instruct Q4_K_M: in both files.
const QWEN: &str = "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa";
/// The other model of the hardware file.
const BIG: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
/// The sentence of a P2P-AI gateway that knows `requirements.min_score` (nexus-p2p-network platform_caps.go).
const KNOWS: &str = "invalid requirements: min_score.benchmark is not a known benchmark id";

// --- helpers ----------------------------------------------------------------------------------------------------

/// A folder of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("p2pide-bench-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(std::fs::canonicalize(d).unwrap())
    }

    fn put(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn model(id: &str, names: &[&str], t2t: u32, extra: Value) -> Value {
    let mut m = json!({"model": id, "names": names, "quality_milli": t2t, "breadth_milli": 10, "imported_milli": 0,
        "benchmarks": 1,
        "types": [{"signature": "t2t", "score": t2t, "coverage_milli": 500, "provisional": false}]});
    m.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    m
}

fn doc(models: Vec<Value>) -> Value {
    json!({"format": SCORES_FORMAT, "scoring_version": "NBS-2026.4", "created_at": "2026-12-22T00:00:00Z",
        "models": models})
}

/// A small and a big model measured on the network, and one known only from published results.
fn three() -> Value {
    doc(vec![
        model(QWEN, &["small-instruct"], 92, json!({})),
        model(BIG, &["Big 70B"], 640, json!({"universal": 300, "universal_network": 300})),
        model(
            "name:vendor/claimed-1",
            &["Claimed 1"],
            900,
            json!({"imported_milli": 1000, "universal": 700, "universal_network": 0}),
        ),
    ])
}

/// A store with the three models, the engine's hardware file and class `gpu-24g`.
fn ready(d: &Dir) -> BenchStore {
    let s = BenchStore::new(&d.0);
    s.set_file(FileKind::Scores, Some(d.put("scores.json", three().to_string().as_bytes()))).unwrap();
    s.set_file(FileKind::Hardware, Some(d.put("hardware.json", HARDWARE.as_bytes()))).unwrap();
    s.set_class("gpu-24g").unwrap();
    s
}

/// `doc` with one value set (or added) at a JSON pointer.
fn with(doc: &Value, pointer: &str, value: Value) -> Vec<u8> {
    let mut d = doc.clone();
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    match d.pointer_mut(parent).unwrap() {
        Value::Object(m) => drop(m.insert(key.into(), value)),
        Value::Array(a) => a[key.parse::<usize>().unwrap()] = value,
        other => panic!("{pointer}: {other}"),
    }
    serde_json::to_vec(&d).unwrap()
}

fn bench(benchmark: &str, min: f64) -> Floor {
    Floor::Benchmark(BenchmarkFloor { benchmark: benchmark.into(), min })
}

fn kind(signature: &str, min: u32, view: View) -> Floor {
    Floor::Type(TypeFloor { signature: signature.into(), min, view })
}

/// The first reason why `model` may not do chat work on this computer, with one floor set.
fn why(s: &BenchStore, model: &str, floor: Floor) -> Option<String> {
    s.set_floors(Role::Chat, vec![floor]).unwrap();
    s.book().unwrap().judge(Role::Chat, model, Place::ThisComputer).err().map(|w| w[0].clone())
}

// --- reading the files ------------------------------------------------------------------------------------------

#[test]
fn real_export_files_are_read_and_joined_by_name() {
    let d = Dir::new();
    let s = BenchStore::new(&d.0);
    s.set_file(FileKind::Scores, Some(d.put("s.json", SCORES.as_bytes()))).unwrap();
    s.set_file(FileKind::Hardware, Some(d.put("h.json", HARDWARE.as_bytes()))).unwrap();
    s.set_class("gpu-24g").unwrap();
    let b = s.book().unwrap();
    // Ollama's spelling of the name in the file, "Qwen2.5-0.5B-Instruct Q4_K_M".
    let v = b.view("qwen2.5:0.5b-instruct-q4_K_M", true);
    assert_eq!((v.matched, v.entry.as_deref()), ("name", Some(QWEN)));
    assert_eq!((v.types[0].title.as_str(), v.types[0].score, v.types[0].provisional), ("text to text", 92, true));
    assert_eq!((v.imported_milli, v.universal), (0, None));
    // The same content id in the hardware file, on this computer's class.
    let row = &v.measured[0];
    assert_eq!((row.title.as_str(), row.shown.as_str(), row.hosts, row.items), ("GSM8K", "30.0 %", 1, 100));
    assert!(b.view("qwen2.5:0.5b-instruct-q4_K_M", false).measured.is_empty(), "not this computer: not shown");

    let st = b.status();
    assert_eq!((st.scores.state, st.scores.models, st.hardware.state, st.hardware.models), ("ok", 1, "ok", 2));
    assert_eq!(st.scores.created_at.as_deref(), Some("2026-12-22T10:58:42Z"));
    assert_eq!(st.classes, ["gpu-24g", "cpu-avx2-32g"]);
    assert!(!st.admitted_only);
}

#[test]
fn one_bad_field_refuses_the_scores_file() {
    use BenchError::{BadFormat, BadJson, BadModel};
    let good = three();
    assert!(parse_scores(good.to_string().as_bytes()).is_ok());
    let t2t = json!({"signature": "t2t", "score": 1, "coverage_milli": 1, "provisional": true});
    for (at, value, error) in [
        ("/format", json!("nexus-bench-scores-v2"), BadFormat),
        ("/scoring_version", json!(""), BadFormat),
        ("/created_at", json!("yesterday"), BadFormat),
        ("/created_at", json!("2026-12-22T00:00:00+00:00"), BadFormat),
        ("/extra", json!(1), BadJson),
        ("/models", json!({}), BadJson),
        ("/models/0", json!("text"), BadJson),
        ("/models/0/color", json!("red"), BadJson),
        ("/models/0/model", json!(BIG), BadModel), // twice in one file
        ("/models/0/model", json!(""), BadModel),
        ("/models/0/names", json!(vec!["x"; 17]), BadModel),
        ("/models/0/names", json!(["a\nb"]), BadModel),
        ("/models/0/names", json!(["x".repeat(201)]), BadModel),
        ("/models/0/imported_milli", json!(1001), BadModel),
        ("/models/0/imported_milli", json!(true), BadJson),
        ("/models/0/imported_milli", json!(-1), BadJson),
        ("/models/0/universal", json!(1001), BadModel),
        ("/models/0/tokens_per_second", json!(-1), BadModel),
        ("/models/0/types", json!([t2t, t2t]), BadModel),
        ("/models/0/types/0/score", json!(1001), BadModel),
        ("/models/0/types/0/score", json!(92.5), BadJson),
        ("/models/0/types/0/signature", json!("T2T"), BadModel),
        ("/models/0/types/0/note", json!(""), BadJson),
    ] {
        assert_eq!(parse_scores(&with(&good, at, value.clone())).err(), Some(error), "{at} = {value}");
    }
}

#[test]
fn one_bad_field_refuses_the_hardware_file() {
    use BenchError::{BadFormat, BadJson, BadModel};
    let good: Value = serde_json::from_str(HARDWARE).unwrap();
    assert!(parse_hardware(HARDWARE.as_bytes()).is_ok());
    for (at, value, error) in [
        ("/format", json!(SCORES_FORMAT), BadFormat),
        ("/max_age_days", json!(0), BadFormat),
        ("/min_items", json!(0), BadFormat),
        ("/admitted_only", json!(1), BadJson),
        ("/models/0/model", json!("../../etc/passwd"), BadModel),
        ("/models/0/model", json!(QWEN), BadModel), // twice in one file
        ("/models/0/hardware", json!([]), BadModel),
        ("/models/0/hardware/0/class", json!("GPU 24"), BadModel),
        ("/models/0/hardware/1/class", json!("gpu-24g"), BadModel),
        ("/models/0/hardware/0/hosts", json!(0), BadModel),
        ("/models/0/hardware/0/hosts_with_card", json!(4), BadModel),
        ("/models/0/hardware/0/peak_memory_mib", Value::Null, BadModel),
        ("/models/0/hardware/0/benchmarks", json!([]), BadModel),
        ("/models/0/hardware/0/benchmarks/0/value_micro", json!(900_000), BadModel), // above its own best value
        ("/models/0/hardware/0/benchmarks/0/value_micro", json!(0.78), BadJson),
        ("/models/0/hardware/0/benchmarks/0/hosts", json!(4), BadModel), // more than the class has
        ("/models/0/hardware/0/benchmarks/0/min_items", json!(99), BadModel), // fewer than the file promises
        ("/models/0/hardware/0/benchmarks/0/benchmark", json!("mmlu"), BadModel), // twice in one class
        ("/models/0/hardware/0/benchmarks/0/gap_milli", json!(-1), BadJson),
        ("/models/0/hardware/0/benchmarks/0/tokens_per_second", Value::Null, BadModel),
        ("/models/0/hardware/0/benchmarks/0/lower_is_better", Value::Null, BadJson),
        ("/models/0/hardware/0/benchmarks/0/newest", json!(""), BadModel),
        ("/models/0/hardware/0/benchmarks/0/note", json!(""), BadJson),
    ] {
        assert_eq!(parse_hardware(&with(&good, at, value.clone())).err(), Some(error), "{at} = {value}");
    }
}

#[test]
fn what_is_not_json_or_too_big_is_refused() {
    let twice = br#"{"format":"nexus-bench-scores-v1","format":"nexus-bench-scores-v1"}"#;
    let deep = vec![b'['; 100_000];
    for bad in [&b""[..], b"[]", b"{", b"\xff\xfe", b"{\"format\":NaN}", twice, &deep] {
        assert_eq!(parse_scores(bad).err(), Some(BenchError::BadJson));
        assert_eq!(parse_hardware(bad).err(), Some(BenchError::BadJson));
    }
    let big = vec![b' '; MAX_FILE as usize + 1];
    assert_eq!(parse_scores(&big).err(), Some(BenchError::TooBig));
    assert_eq!(parse_hardware(&big).err(), Some(BenchError::TooBig));
    let mut many: Value = serde_json::from_str(HARDWARE).unwrap();
    many["models"] = json!(vec![json!({"model": "", "hardware": []}); 200_001]);
    assert_eq!(parse_hardware(many.to_string().as_bytes()).err(), Some(BenchError::TooManyModels));
}

#[test]
fn only_a_plain_file_at_an_absolute_path_is_accepted() {
    let d = Dir::new();
    let s = ready(&d);
    let before = s.settings().unwrap();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut bad = vec![d.0.clone(), d.0.join("missing.json"), PathBuf::from("scores.json")];
    #[cfg(unix)]
    {
        let link = d.0.join("link.json");
        std::os::unix::fs::symlink(d.0.join("scores.json"), &link).unwrap();
        let pipe = d.0.join("pipe"); // must not block
        assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        bad.extend([link, pipe]);
    }
    for p in bad {
        assert_eq!(s.set_file(FileKind::Scores, Some(p.clone())), Err(BenchError::Unreadable), "{p:?}");
    }
    // The two files swapped: each reader knows its own format.
    let swapped = s.set_file(FileKind::Scores, Some(d.0.join("hardware.json")));
    assert_eq!(swapped, Err(BenchError::BadJson));
    let sparse = std::fs::File::create(d.0.join("big.json")).unwrap();
    sparse.set_len(MAX_FILE + 1).unwrap();
    assert_eq!(s.set_file(FileKind::Scores, Some(d.0.join("big.json"))), Err(BenchError::TooBig));
    assert_eq!(s.settings().unwrap(), before, "a refused change changes nothing");
}

#[test]
fn a_changed_file_is_read_again_and_a_damaged_one_fails_closed() {
    let d = Dir::new();
    let s = ready(&d);
    let floor = || kind("t2t", 600, View::All);
    assert_eq!(why(&s, "big:70b", floor()), None);
    d.put("scores.json", doc(vec![model(BIG, &["Big 70B"], 599, json!({}))]).to_string().as_bytes());
    assert_eq!(why(&s, "big:70b", floor()).unwrap(), "text to text score at least 600 of 1000: big:70b has 599");
    d.put("scores.json", b"{");
    assert!(why(&s, "big:70b", floor()).unwrap().contains("not valid JSON"));
    std::fs::remove_file(d.0.join("scores.json")).unwrap();
    assert!(why(&s, "big:70b", floor()).unwrap().contains("missing"));
    let b = s.book().unwrap();
    let st = b.status();
    assert_eq!((st.scores.state, st.scores.models, st.hardware.state), ("error", 0, "ok"));
    // The model list must not call a model unknown when it is the file that can't be read.
    assert_eq!(b.view("big:70b", true).matched, "error");
    s.set_file(FileKind::Scores, None).unwrap();
    assert!(why(&s, "big:70b", floor()).unwrap().contains("no benchmark file is chosen"));
    let b = s.book().unwrap();
    assert_eq!((b.status().scores.state, b.view("big:70b", true).matched), ("off", "off"));
}

// --- which entry belongs to a model -------------------------------------------------------------------------------

#[test]
fn names_are_matched_whole_and_a_shared_name_matches_nothing() {
    for (name, key) in [
        ("OpenAI/GPT-5 Mini", "gpt-5-mini"),
        ("gpt-5:mini", "gpt-5-mini"),
        ("qwen2.5:0.5b-instruct-q4_K_M", "qwen2.5-0.5b-instruct-q4-k-m"),
        ("big:latest", "big"),
        ("gpt-5#high", "gpt-5"),
        ("///", ""),
        ("", ""),
    ] {
        assert_eq!(name_key(name), key, "{name}");
    }
    assert_eq!(name_key(&"x".repeat(5000)).len(), 200);

    let d = Dir::new();
    let s = BenchStore::new(&d.0);
    let twins = doc(vec![
        model("a", &["Twin", "Only A"], 700, json!({})),
        model("b", &["vendor/twin"], 100, json!({})),
        model("id:vendor/by-id", &[], 700, json!({})),
    ]);
    s.set_file(FileKind::Scores, Some(d.put("s.json", twins.to_string().as_bytes()))).unwrap();
    let floor = || kind("t2t", 50, View::All);
    assert_eq!(why(&s, "only-a", floor()), None);
    assert_eq!(why(&s, "by-id", floor()), None);
    assert!(why(&s, "twin", floor()).unwrap().contains("two entries have this name"));
    assert_eq!(s.book().unwrap().view("twin", true).matched, "shared");
    assert!(why(&s, "only", floor()).unwrap().contains("no benchmark entry"), "no prefix match");
    assert!(why(&s, "///", floor()).unwrap().contains("no benchmark entry"));

    // The person picks one of the two; a pick that is gone from the file is unknown, never another model.
    s.set_pick("twin", Some("a")).unwrap();
    assert_eq!(why(&s, "twin", floor()), None);
    assert_eq!(s.book().unwrap().view("twin", true).matched, "picked");
    assert_eq!(s.set_pick("twin", Some("c")), Err(BenchError::BadPick));
    assert_eq!(s.set_pick("bad model\n", Some("a")), Err(BenchError::BadPick));
    let one = doc(vec![model("b", &["vendor/twin"], 1000, json!({}))]);
    d.put("s.json", one.to_string().as_bytes());
    assert!(why(&s, "twin", floor()).unwrap().contains("no longer in the file"));
    s.set_pick("twin", None).unwrap();
    assert_eq!(why(&s, "twin", floor()), None, "by name again");
}

#[test]
fn a_pick_can_name_an_entry_of_the_hardware_file_only() {
    let d = Dir::new();
    let s = BenchStore::new(&d.0);
    s.set_file(FileKind::Hardware, Some(d.put("h.json", HARDWARE.as_bytes()))).unwrap();
    s.set_class("gpu-24g").unwrap();
    assert!(why(&s, "my-model", bench("gsm8k", 0.78)).unwrap().contains("no result"));
    s.set_pick("my-model", Some(BIG)).unwrap();
    assert_eq!(why(&s, "my-model", bench("gsm8k", 0.78)), None);
}

// --- minimum scores -----------------------------------------------------------------------------------------------

#[test]
fn a_minimum_that_is_not_understood_is_an_error() {
    for bad in [
        json!({}),
        json!("t2t"),
        json!([1]),
        json!([{}]),
        json!([{"type": "t2t"}]),
        json!([{"type": "t2t", "min": true}]),
        json!([{"type": "t2t", "min": 600.5}]),
        json!([{"type": "t2t", "min": -1}]),
        json!([{"type": "t2t", "min": 1, "view": "mine"}]),
        json!([{"type": "t2t", "min": 1, "extra": 1}]),
        json!([{"benchmark": "gsm8k"}]),
        json!([{"benchmark": "gsm8k", "min": "0.5"}]),
        json!([{"benchmark": "gsm8k", "min": null}]),
        json!([{"benchmark": "gsm8k", "type": "t2t", "min": 1}]),
        json!([{"benchmark": "gsm8k", "min": 0.5, "view": "network"}]),
    ] {
        assert!(serde_json::from_value::<Vec<Floor>>(bad.clone()).is_err(), "{bad}");
    }
    let read: Vec<Floor> = serde_json::from_value(json!([
        {"type": "t2t", "min": 600}, {"benchmark": "humaneval-plus", "min": 0.6}, {"type": "universal", "min": 1, "view": "network"}
    ]))
    .unwrap();
    let same = [kind("t2t", 600, View::All), bench("humaneval-plus", 0.6), kind("universal", 1, View::Network)];
    assert_eq!(read, same);
    assert_eq!(check_floors(Role::Agent, &read), Ok(()));

    let one = |f: Floor| check_floors(Role::Chat, &[f]);
    for bad in [
        kind("t2t", 1001, View::All),
        kind("T2T", 1, View::All),
        kind("", 1, View::All),
        bench("../x", 1.0),
        bench("", 1.0),
        bench("gsm8k", -0.1),
        bench("gsm8k", 1_000_001.0),
        bench("gsm8k", f64::NAN),
        bench("gsm8k", f64::INFINITY),
    ] {
        assert_eq!(one(bad.clone()), Err(BenchError::BadFloor), "{bad:?}");
    }
    let twice = [kind("t2t", 1, View::All), kind("t2t", 2, View::Network)];
    assert_eq!(check_floors(Role::Chat, &twice), Err(BenchError::TwoFloors));
    let five: Vec<Floor> = (0..5).map(|i| bench(&format!("b{i}"), 1.0)).collect();
    assert_eq!(check_floors(Role::Chat, &five), Err(BenchError::TooManyFloors));
    for role in [Role::Autopilot, Role::Improve] {
        assert_eq!(check_floors(role, &[bench("gsm8k", 0.5)]), Err(BenchError::MissionBenchmark));
        assert_eq!(check_floors(role, &[kind("t2t", 500, View::All)]), Ok(()));
    }
}

#[test]
fn a_benchmark_minimum_uses_the_class_of_this_computer() {
    let d = Dir::new();
    let s = ready(&d);
    let gsm = |min| bench("gsm8k", min);
    assert_eq!(why(&s, "big-70b", gsm(0.78)), None, "exactly the measured value is enough");
    assert_eq!(
        why(&s, "big-70b", gsm(0.780_001)).unwrap(),
        "GSM8K at least 78.0 %: big-70b has 78.0 % here",
        "compared in millionths, not as shown"
    );
    // The small model is found by its name in the scores file, then by that id in the hardware file.
    assert!(why(&s, "small-instruct", gsm(0.5)).unwrap().contains("has 30.0 % here"));
    assert!(why(&s, "claimed-1", gsm(0.1)).unwrap().contains("no result for it on gpu-24g"));
    assert!(why(&s, "big-70b", bench("bfcl", 0.1)).unwrap().contains("no result"));
    s.set_class("cpu-avx2-32g").unwrap();
    assert!(why(&s, "big-70b", gsm(0.78)).unwrap().contains("has 77.0 % here"));
    assert!(why(&s, "big-70b", bench("librispeech-clean-wer", 0.01)).unwrap().contains("lower value is better"));
    s.set_class("tpu-1").unwrap();
    assert!(why(&s, "big-70b", gsm(0.1)).unwrap().contains("no result for it on tpu-1"));
    s.set_class("").unwrap();
    assert!(why(&s, "big-70b", gsm(0.1)).unwrap().contains("class is not set"));
    for bad in ["GPU 24", "-gpu", "a/b", &"x".repeat(49)] {
        assert_eq!(s.set_class(bad), Err(BenchError::BadClass), "{bad}");
    }
    s.set_class("gpu-24g").unwrap();
    s.set_file(FileKind::Hardware, None).unwrap();
    assert!(why(&s, "big-70b", gsm(0.1)).unwrap().contains("no benchmark file is chosen"));
}

#[test]
fn published_claims_are_labelled_and_can_be_refused() {
    let d = Dir::new();
    let s = ready(&d);
    let claimed = "vendor/claimed-1";
    assert_eq!(why(&s, claimed, kind("t2t", 800, View::All)), None);
    assert!(why(&s, claimed, kind("t2t", 1, View::Network)).unwrap().contains("partly published by others"));
    assert_eq!(why(&s, claimed, kind("universal", 700, View::All)), None);
    assert!(why(&s, claimed, kind("universal", 701, View::All)).unwrap().contains("has 700"));
    assert!(why(&s, claimed, kind("universal", 1, View::Network)).unwrap().contains("has 0"));
    assert!(why(&s, claimed, kind("t2i", 1, View::All)).unwrap().contains("no such score"));
    assert!(why(&s, "small-instruct", kind("universal", 0, View::All)).unwrap().contains("no such score"));
    assert_eq!(why(&s, "big:70b", kind("t2t", 640, View::Network)), None);
    assert_eq!(s.book().unwrap().view(claimed, true).imported_milli, 1000);
}

#[test]
fn every_minimum_counts_and_every_reason_is_named() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Agent, vec![kind("t2t", 600, View::All), bench("gsm8k", 0.7), kind("t2i", 1, View::All)])
        .unwrap();
    let b = s.book().unwrap();
    let judge = |m: &str, p| b.judge(Role::Agent, m, p);
    let reasons = judge("small-instruct", Place::ThisComputer).unwrap_err();
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert_eq!(judge("big-70b", Place::ThisComputer).unwrap_err().len(), 1);
    // Kinds of work are separate: chat has no minimum here.
    assert_eq!(b.judge(Role::Chat, "small-instruct", Place::Elsewhere), Ok(Verdict::Go));

    s.set_floors(Role::Agent, vec![kind("t2t", 600, View::All), bench("gsm8k", 0.7)]).unwrap();
    let b = s.book().unwrap();
    assert!(b.asks_benchmark(Role::Agent) && !b.asks_benchmark(Role::Chat));
    let judge = |m: &str, p| b.judge(Role::Agent, m, p);
    assert_eq!(judge("big-70b", Place::ThisComputer), Ok(Verdict::Go));
    // On a gateway the benchmark is the gateway's to check, and the type score is still checked here.
    let ask = Verdict::AskGateway(json!({"benchmark": "gsm8k", "min": 0.7}));
    assert_eq!(judge("big-70b", Place::Gateway), Ok(ask));
    assert!(judge("small-instruct", Place::Gateway).unwrap_err()[0].contains("has 92"));
    assert!(judge("big-70b", Place::Elsewhere).unwrap_err()[0].contains("can't check a benchmark minimum"));

    s.set_floors(Role::Agent, vec![bench("gsm8k", 0.1), bench("mmlu", 0.1)]).unwrap();
    let b = s.book().unwrap();
    assert_eq!(b.judge(Role::Agent, "big-70b", Place::ThisComputer), Ok(Verdict::Go));
    let two = b.judge(Role::Agent, "big-70b", Place::Gateway).unwrap_err();
    assert!(two.len() == 1 && two[0].contains("one benchmark per request"), "{two:?}");
}

// --- settings -----------------------------------------------------------------------------------------------------

#[test]
fn settings_survive_a_restart_and_damage_is_never_no_minimum() {
    let d = Dir::new();
    let s = ready(&d);
    let floors = vec![kind("t2t", 600, View::Network), bench("gsm8k", 0.7)];
    s.set_floors(Role::Agent, floors.clone()).unwrap();
    s.set_pick("my-model", Some(BIG)).unwrap();
    let again = BenchStore::new(&d.0);
    let kept = again.settings().unwrap();
    assert_eq!((&kept.floors[&Role::Agent], kept.hardware_class.as_deref()), (&floors, Some("gpu-24g")));
    assert_eq!(kept.picks["my-model"], BIG);
    let file = d.0.join("bench-scores.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let good: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(good["floors"]["agent"][0], json!({"type": "t2t", "min": 600, "view": "network"}));

    let url = "http://127.0.0.1:9".to_string(); // nothing listens; nothing may be sent either
    for (at, value) in [
        ("/floors/agent/0/min", json!(5000)),
        ("/floors/agent/0/min", json!("600")),
        ("/floors/agent/0/view", json!("mine")),
        ("/floors/agent", json!({})),
        ("/floors/planner", json!([])),
        ("/floors/improve", json!([{"benchmark": "gsm8k", "min": 0.5}])),
        ("/hardware_class", json!("GPU 24")),
        ("/scores_file", json!("scores.json")),
        ("/picks/my-model", json!("a\nb")),
        ("/color", json!("red")),
    ] {
        std::fs::write(&file, with(&good, at, value.clone())).unwrap();
        assert_eq!(s.settings().err(), Some(BenchError::Settings), "{at} = {value}");
        assert!(s.book().is_err());
        // Even a kind of work without a minimum is stopped: nobody can tell what was asked.
        let refused = s.admit(Role::Chat, "big-70b", client(Kind::Local, &url)).unwrap_err();
        assert!(refused.contains("settings are damaged"), "{refused}");
        assert_eq!(s.set_class("gpu-24g"), Err(BenchError::Settings), "no change on top of damage");
    }
    for bytes in [&b""[..], b"{", b"null"] {
        std::fs::write(&file, bytes).unwrap();
        assert_eq!(s.settings().err(), Some(BenchError::Settings));
    }
    s.reset().unwrap();
    assert_eq!(s.settings().unwrap(), Default::default());
}

#[test]
fn an_empty_list_removes_a_minimum() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Improve, vec![kind("t2t", 600, View::All)]).unwrap();
    assert!(s.settings().unwrap().floors.contains_key(&Role::Improve));
    s.set_floors(Role::Improve, vec![]).unwrap();
    assert!(s.settings().unwrap().floors.is_empty());
}

// --- what the window shows ------------------------------------------------------------------------------------------

#[test]
fn the_picker_shows_scores_and_what_each_kind_of_work_refuses() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Agent, vec![kind("t2t", 600, View::All), bench("gsm8k", 0.7)]).unwrap();
    s.set_floors(Role::Improve, vec![kind("t2t", 95, View::All)]).unwrap();
    let b = s.book().unwrap();
    let here = b.view("small-instruct", true);
    assert_eq!(here.refused.keys().copied().collect::<Vec<_>>(), [Role::Agent, Role::Improve]);
    assert_eq!(here.refused[&Role::Agent].len(), 2);
    assert!(here.gateway.is_empty());
    // Behind a gateway the benchmark is not judged from this computer's results, and not shown as measured.
    let far = b.view("small-instruct", false);
    assert_eq!((far.refused[&Role::Agent].len(), far.measured.len()), (1, 0));
    assert_eq!(far.gateway[&Role::Agent], ["GSM8K at least 70.0 %"]);
    let big = b.view("big:70b", true);
    assert!(big.refused.is_empty());
    let rows: Vec<&str> = big.measured.iter().map(|r| r.title.as_str()).collect();
    assert_eq!((rows, big.universal), (vec!["GSM8K", "MMLU"], Some(300)));
    let v = serde_json::to_value(here).unwrap();
    assert_eq!(v["refused"]["improve"][0], "text to text score at least 95 of 1000: small-instruct has 92");

    let st = b.status();
    let ids: Vec<&str> = st.measures.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, ["t2t", "universal", "gsm8k", "mmlu"], "no benchmark where lower is better");
    assert_eq!(serde_json::to_value(&st).unwrap()["floors"]["improve"][0]["min"], 95);
}

#[test]
fn an_entry_is_found_by_its_words() {
    let d = Dir::new();
    let b = ready(&d).book().unwrap();
    let hits = b.search("CLAIMED 1");
    assert_eq!(hits.len(), 1);
    assert_eq!(
        (hits[0].entry.as_str(), hits[0].text_score, hits[0].imported),
        ("name:vendor/claimed-1", Some(900), true)
    );
    assert_eq!(b.search("70b big")[0].name, "Big 70B");
    for nothing in ["", "   ", "%%", "claimed 2"] {
        assert!(b.search(nothing).is_empty(), "{nothing:?}");
    }
    assert!(b.search(&"zz ".repeat(100_000)).is_empty());
}

#[test]
fn types_are_named_in_words() {
    for (id, title) in [
        ("t2t", "text to text"),
        ("ti2t", "text and images to text"),
        ("t2v", "text to video"),
        ("weird9", "weird9"),
        ("q2t", "q2t"),
    ] {
        assert_eq!(signature_title(id), title);
    }
}

// --- who checks, and the gateway --------------------------------------------------------------------------------------

#[test]
fn a_model_runs_here_only_on_this_computers_own_servers() {
    for (k, url, here) in [
        (Kind::Nexus, "http://127.0.0.1:11520", true),
        (Kind::TandemForge, "http://127.0.0.1:8765", true),
        (Kind::Manual, "http://127.0.0.1:11434", true),
        (Kind::Manual, "http://localhost", true),
        (Kind::Manual, "https://[::1]:8443", true),
        (Kind::Manual, "https://127.0.0.1.example.org", false),
        (Kind::Manual, "https://localhost.example.org:443", false),
        (Kind::Manual, "https://gw.example.org", false),
        (Kind::Local, "https://127.0.0.1:8443", false), // a gateway: its nodes run the models
        (Kind::Public, "https://127.0.0.1", false),
    ] {
        assert_eq!(runs_here(k, url), here, "{k:?} {url}");
    }
    let far = "https://gw.example.org";
    let near = "http://127.0.0.1:11434";
    let place = |k, url, knows| place_for(k, url, || knows);
    assert_eq!(place(Kind::Manual, far, Ok(true)), Ok(Place::Gateway));
    assert_eq!(place(Kind::Manual, far, Ok(false)), Ok(Place::Elsewhere));
    assert_eq!(place(Kind::Manual, near, Ok(true)), Ok(Place::Gateway), "a gateway decides itself, also here");
    assert_eq!(place(Kind::Manual, near, Ok(false)), Ok(Place::ThisComputer));
    assert_eq!(place(Kind::Local, near, Ok(false)), Ok(Place::Elsewhere));
    assert_eq!(place(Kind::Manual, near, Err(NetError::Auth)), Err(NetError::Auth), "no guess");
    let never = || -> Result<bool, NetError> { panic!("must not be asked") };
    assert_eq!(place_for(Kind::Nexus, near, never), Ok(Place::ThisComputer));
}

fn entry(kind: Kind, url: &str) -> Gateway {
    Gateway { id: "00000000000000aa".into(), name: "test".into(), url: url.into(), kind, ca_pem: None, account: None }
}

fn client(kind: Kind, url: &str) -> Client {
    Client::new(&entry(kind, url), (kind != Kind::Nexus).then(|| "p2p_test_key_123".into())).unwrap()
}

/// A gateway that gives these answers in this order and then stops listening; its handle returns the requests' JSON
/// bodies.
fn gateway(answers: Vec<(&'static str, String)>) -> (String, JoinHandle<Vec<Value>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let h = thread::spawn(move || {
        let mut seen = Vec::new();
        for (status, body) in answers {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (mut req, mut buf) = (Vec::new(), [0u8; 4096]);
            let end = loop {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "the request ended early");
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req);
                let Some(i) = text.find("\r\n\r\n") else { continue };
                let head = text[..i].to_ascii_lowercase();
                let len =
                    head.lines().find_map(|l| l.strip_prefix("content-length: ")).unwrap().parse::<usize>().unwrap();
                if req.len() >= i + 4 + len {
                    break i + 4;
                }
            };
            assert!(req.starts_with(b"POST /v1/chat/completions HTTP/1.1\r\n"));
            seen.push(serde_json::from_slice(&req[end..]).unwrap());
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            s.write_all(head.as_bytes()).and_then(|()| s.write_all(body.as_bytes())).unwrap();
        }
        seen
    });
    (url, h)
}

fn error(message: &str, code: &str) -> String {
    json!({"error": {"message": message, "type": "invalid_request_error", "code": code}}).to_string()
}

fn answer() -> (&'static str, String) {
    (
        "200 OK",
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".into(),
    )
}

fn chat(c: &Client, model: &str) -> Result<String, NetError> {
    let mut text = String::new();
    let msgs = [Msg { role: "user".into(), content: "a private question".into() }];
    c.chat_stream(model, &msgs, &mut |t| {
        text.push_str(t);
        true
    })?;
    Ok(text)
}

#[test]
fn a_gateway_that_knows_the_field_gets_the_benchmark_minimum() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Agent, vec![bench("gsm8k", 0.7)]).unwrap();
    let (url, h) = gateway(vec![("400 Bad Request", error(KNOWS, "invalid_request")), answer(), answer()]);
    // The model has no entry here at all: its nodes are the gateway's to judge.
    let c = s.admit(Role::Agent, "unknown:7b", client(Kind::Manual, &url)).unwrap();
    assert_eq!(chat(&c, "unknown:7b").unwrap(), "hi");
    c.agent_step("unknown:7b", &[json!({"role": "user", "content": "x"})], &json!([]), &mut |_| true).unwrap();
    let seen = h.join().unwrap();
    // The question holds nothing of the conversation.
    assert_eq!(seen[0]["requirements"], json!({"min_score": {"benchmark": "", "min": 0}}));
    assert_eq!(seen[0]["messages"], json!([{"role": "user", "content": "."}]));
    for sent in &seen[1..] {
        assert_eq!(sent["requirements"], json!({"min_score": {"benchmark": "gsm8k", "min": 0.7}}));
    }
}

#[test]
fn nothing_is_sent_when_nobody_can_check_the_benchmark() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Chat, vec![bench("gsm8k", 0.1)]).unwrap();
    let old = error("invalid requirements: json: unknown field \"min_score\"", "invalid_request");
    let near = error(&format!("{KNOWS} "), "invalid_request");
    for (status, body, says) in [
        ("200 OK", "{\"choices\":[]}".to_string(), "can't check a benchmark minimum"), // ignores the field
        ("400 Bad Request", old, "can't check a benchmark minimum"),
        ("400 Bad Request", near, "can't check a benchmark minimum"), // almost the sentence
        ("400 Bad Request", "<html>".to_string(), "can't check a benchmark minimum"),
        ("401 Unauthorized", error(KNOWS, "x"), "refused the key"),
        ("503 Service Unavailable", String::new(), "can't be checked"),
    ] {
        let (url, h) = gateway(vec![(status, body.clone())]);
        let refused = s.admit(Role::Chat, "big-70b", client(Kind::Local, &url)).unwrap_err();
        assert!(refused.starts_with("not sent") && refused.contains(says), "{status} {body}: {refused}");
        assert_eq!(h.join().unwrap().len(), 1, "only the question was sent");
    }
    let gone = s.admit(Role::Chat, "big-70b", client(Kind::Local, "http://127.0.0.1:9")).unwrap_err();
    assert!(gone.contains("could not reach the gateway"), "{gone}");
}

#[test]
fn a_model_server_on_this_computer_is_judged_with_this_computers_results() {
    let d = Dir::new();
    let s = ready(&d);
    s.set_floors(Role::Chat, vec![bench("gsm8k", 0.7), kind("t2t", 100, View::All)]).unwrap();
    // NEXUS Engine is never asked: it runs its models here.
    let (url, h) = gateway(vec![answer()]);
    let c = s.admit(Role::Chat, "big-70b", client(Kind::Nexus, &url)).unwrap();
    assert_eq!(chat(&c, "big-70b").unwrap(), "hi");
    assert_eq!(h.join().unwrap()[0].get("requirements"), None);
    // A model server typed in by hand (Ollama and others) ignores the field, so the results here decide.
    let (url, h) = gateway(vec![("200 OK", "{}".into()), ("200 OK", "{}".into())]);
    assert!(s.admit(Role::Chat, "big-70b", client(Kind::Manual, &url)).is_ok());
    let refused = s.admit(Role::Chat, "small-instruct", client(Kind::Manual, &url)).unwrap_err();
    assert_eq!(
        refused,
        "not sent, your minimum score for chat is not met. GSM8K at least 70.0 %: small-instruct has 30.0 % here. \
         text to text score at least 100 of 1000: small-instruct has 92"
    );
    h.join().unwrap();
}

#[test]
fn type_minimums_ask_no_server_and_no_minimum_reads_no_file() {
    let d = Dir::new();
    let s = ready(&d);
    // Nothing listens there, so any request would be an error.
    let c = || client(Kind::Manual, "http://127.0.0.1:9");
    s.set_floors(Role::Autopilot, vec![kind("t2t", 600, View::All)]).unwrap();
    assert!(s.admit(Role::Autopilot, "big:70b", c()).is_ok());
    let refused = s.admit(Role::Autopilot, "small-instruct", c()).unwrap_err();
    assert!(refused.contains("for Autopilot is not met"), "{refused}");
    // A damaged file stops only the kinds of work that need it.
    std::fs::write(d.0.join("scores.json"), "{").unwrap();
    assert!(s.admit(Role::Autopilot, "big:70b", c()).unwrap_err().contains("not valid JSON"));
    assert!(s.admit(Role::Improve, "small-instruct", c()).is_ok());
}

#[test]
fn a_gateways_refusal_is_said_in_plain_words() {
    let off = error("minimum scores are off: <b>node-7</b>", "min_score_off");
    let not_met = error("no node: <b>node-7</b>", "min_score_not_met");
    for (status, body, says) in [
        ("400 Bad Request", off, "switched off"),
        ("503 Service Unavailable", not_met, "no computer behind this gateway"),
    ] {
        let (url, h) = gateway(vec![(status, body)]);
        let e = chat(&client(Kind::Manual, &url), "m").unwrap_err();
        assert!(matches!(e, NetError::Gateway(m) if m.contains(says) && !m.contains("node-7")), "{e:?}");
        h.join().unwrap();
    }
    assert!(is_min_score_answer(error(KNOWS, "invalid_request").as_bytes()));
    for other in ["", "[]", "{}", r#"{"error":"x"}"#, r#"{"error":{"message":5}}"#, r#"{"error":{"code":"min_score"}}"#]
    {
        assert!(!is_min_score_answer(other.as_bytes()) && refusal(other.as_bytes()).is_none(), "{other}");
    }
}

/// The same gate and client against the real programs. `scripts/min_score_e2e.sh` sets the variables: two addresses on
/// 127.0.0.1 (minimum scores on, and off), a file with the key, and the model its node has a signed result for (GSM8K,
/// between 30 % and 90 %).
#[test]
#[ignore = "needs a running gateway and node; run via scripts/min_score_e2e.sh"]
fn a_real_gateway_checks_the_minimum() {
    let var =
        |n: &str| std::env::var(format!("P2PIDE_REAL_{n}")).unwrap_or_else(|_| panic!("P2PIDE_REAL_{n} is not set"));
    let model = var("MODEL");
    let key = std::fs::read_to_string(var("KEY_FILE")).unwrap().trim().to_string();
    let to = |url: &str| {
        // SECURITY: this test sends a key, so it talks to this computer only (CWE-918).
        assert!(url.starts_with("http://127.0.0.1:"), "{url}");
        Client::new(&entry(Kind::Local, url), Some(key.clone())).unwrap()
    };
    let d = Dir::new();
    let s = ready(&d);
    let ask = |url: &str, min: f64| {
        s.set_floors(Role::Agent, vec![bench("gsm8k", min)]).unwrap();
        s.admit(Role::Agent, &model, to(url)).expect("the gateway understands the question")
    };
    let on = var("GATEWAY_ON");

    let c = ask(&on, 0.3);
    let said = chat(&c, &model).unwrap();
    assert!(!said.trim().is_empty());
    println!("PASS minimum met: the model answered {} characters", said.chars().count());
    let tool = json!([{"type": "function", "function": {"name": "read_file", "description": "Read a file",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}]);
    c.agent_step(&model, &[json!({"role": "user", "content": "Say hi."})], &tool, &mut |_| true).unwrap();
    println!("PASS minimum met: an agent step is answered too");

    let refused = |c: &Client| match chat(c, &model) {
        Err(NetError::Gateway(m)) => m,
        other => panic!("expected a refusal in fixed words: {other:?}"),
    };
    let m = refused(&ask(&on, 0.9));
    assert!(m.contains("no computer behind this gateway"), "{m}");
    println!("PASS minimum too high: {m}");
    let m = refused(&ask(&var("GATEWAY_OFF"), 0.3));
    assert!(m.contains("switched off"), "{m}");
    println!("PASS feature off: {m}");
}
