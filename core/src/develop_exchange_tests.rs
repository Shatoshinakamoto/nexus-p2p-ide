//! Tests of `develop_exchange.rs` (FQK-42, FQK-8): generated documents in the shape NEXUS Develop writes, imported,
//! changed on both sides and exported again. The generator is seeded, so a failure names a seed that repeats it.
//! No files, no network. The NEXUS side is played by documents of its published shape, not by the NEXUS program.

use super::*;
use crate::ade::{apply, Actor, SCHEMA, SCHEMA_V1};

const PJ: &str = "pj_0123456789abcdef";
const NOW: i64 = 1_798_243_200; // 2026-12-26

/// A small seeded generator (SplitMix64); test data only, never for secrets.
struct Gen(u64);
impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<T: Copy>(&mut self, a: &[T]) -> T {
        a[self.below(a.len())]
    }
    fn hex(&mut self) -> String {
        format!("{:016x}", self.next())
    }
    fn words(&mut self, n: usize) -> String {
        const W: [&str; 16] = [
            "parser", "cache", "ship", "Añadir", "tests", "review", "colour", "✓", "index", "plan", "slow", "über",
            "retry", "docs", "日本", "queue",
        ];
        (0..n).map(|_| self.pick(&W)).collect::<Vec<_>>().join(" ")
    }
    fn ms(&mut self) -> Value {
        // Whole and fractional milliseconds, as both occur.
        json!(1.7e12 + (self.below(90_000_000_000) as f64) + self.pick(&[0.0, 0.5, 0.123, 0.4567891]))
    }
    fn ids(&mut self, prefix: &str, n: usize) -> Vec<String> {
        (0..self.below(n + 1)).map(|_| format!("{prefix}_{}", self.hex())).collect()
    }
}

/// A `develop-export/v2` document as NEXUS writes it, with every field of every record.
fn nexus_doc(g: &mut Gen) -> Value {
    let checks: Vec<Value> = (0..g.below(4))
        .map(|_| {
            json!({"id": format!("ck_{}", g.hex()), "projectId": PJ, "name": g.words(2),
                "argv": ["cargo", "test", g.words(1)], "workdir": g.pick(&["", "core", "app/src"]),
                "timeoutSecs": 1 + g.below(3600), "source": g.pick(&["person", "model", "github-actions"]),
                "rev": 1 + g.below(5), "createdAt": g.ms(), "updatedAt": g.ms()})
        })
        .collect();
    let ids: Vec<String> = (0..1 + g.below(6)).map(|_| format!("it_{}", g.hex())).collect();
    let items: Vec<Value> = (0..ids.len())
        .map(|k| {
            let links: Vec<Value> = checks.iter().filter(|_| g.below(2) == 0).map(|c| c["id"].clone()).collect();
            // Links go to earlier items, so there is no circle; NEXUS refuses one.
            let parent = if k > 0 && g.below(3) == 0 { json!(ids[g.below(k)]) } else { Value::Null };
            let needs: Vec<&String> = ids[..k].iter().filter(|_| g.below(3) == 0).collect();
            let lines = (0..g.below(4)).map(|_| json!({"text": g.words(3), "done": g.below(2) == 0}));
            let checklist: Vec<Value> = lines.collect();
            let mut item = json!({"id": ids[k], "projectId": PJ,
                "kind": g.pick(&["plan", "todo", "goal", "roadmap"]), "title": g.words(3),
                "detail": g.pick(&["", "one\ntwo\n", " kept as is "]),
                "state": g.pick(&["triage", "queued", "now", "blocked", "review", "done", "cancelled"]),
                "priority": g.below(4), "order": k as f64 + 0.5, "parentId": parent, "dependsOn": needs,
                "threadIds": g.ids("th", 2), "checkIds": links, "checklist": checklist,
                "milestone": g.pick(&["", "M1", "Release 2"]), "author": g.pick(&["person", "model", "imported"]),
                "rev": 1 + g.below(9), "createdAt": g.ms(), "updatedAt": g.ms()});
            // What NEXUS itself carries for a third program.
            if g.below(3) == 0 {
                item["energy"] = json!(g.below(9));
                item["x"] = json!({"deep": [g.words(1), null, true]});
            }
            item
        })
        .collect();
    let notes: Vec<Value> = (0..g.below(4))
        .map(|_| {
            json!({"id": format!("nt_{}", g.hex()), "projectId": PJ,
                "kind": g.pick(&["brainstorm", "research", "credits", "artifact"]), "title": g.words(2),
                "body": g.words(20), "sources": g.pick(&[&[][..], &["https://example.com/a"]]), "threadId": null,
                "format": g.pick(&["", "markdown"]), "author": "person", "rev": 1 + g.below(3),
                "createdAt": g.ms(), "updatedAt": g.ms()})
        })
        .collect();
    json!({"schema": V2, "from": "nexus-develop", "projectId": PJ, "items": items, "checks": checks, "notes": notes,
        "tombstones": []})
}

fn take(ids: &[&Value]) -> Choices {
    Choices { theirs: ids.iter().filter_map(|v| v.as_str().map(String::from)).collect(), ..Default::default() }
}

fn get(b: &mut Board, doc: &Value) -> Result<Report, ImportError> {
    import(b, doc, "imported file (x, 2026-12-26)", &Choices::default(), &[], NOW)
}

fn out(b: &Board) -> Value {
    export_v2(b, PJ, &[]).unwrap().0
}

fn by_id(doc: &Value) -> BTreeMap<String, Value> {
    let lists = ["items", "checks", "notes"].map(|k| doc[k].as_array().cloned().unwrap_or_default());
    lists.concat().into_iter().map(|r| (r["id"].as_str().unwrap().to_string(), r)).collect()
}

/// FQK-42 / FQK-8: every id and every field comes back, held ones as the same bytes. Only the author differs, by
/// design: what came from a file is not the person's here.
#[test]
fn a_thousand_boards_go_through_the_ide_and_back_unchanged() {
    for seed in 0..1_000 {
        let mut g = Gen(seed);
        let doc = nexus_doc(&mut g);
        let mut b = Board::default();
        let r = get(&mut b, &doc).unwrap_or_else(|e| panic!("seed {seed}: {}", e.0));
        // The board is also written to disk and read again on the way, as in the app.
        let b: Board = serde_json::from_slice(&serde_json::to_vec(&b).unwrap()).unwrap();
        ade::validate(&b).unwrap();
        let text = serde_json::to_string(&out(&b)).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        let (sent, got) = (by_id(&doc), by_id(&back));
        assert_eq!(sent.len(), r.added.len(), "seed {seed}");
        assert_eq!(sent.keys().collect::<Vec<_>>(), got.keys().collect::<Vec<_>>(), "seed {seed}");
        for (id, mut want) in sent {
            let mut have = got[&id].clone();
            for v in [&mut want, &mut have] {
                v.as_object_mut().unwrap().remove("author");
            }
            assert_eq!(
                serde_json::to_string(&want).unwrap(),
                serde_json::to_string(&have).unwrap(),
                "seed {seed} {id}"
            );
        }
        assert!(got.values().all(|v| v.get("author").is_none_or(|a| a != "person")), "seed {seed}");
    }
}

/// FQK-8: nothing imported is done, approved or the person's.
#[test]
fn an_import_is_never_done_approved_or_by_the_person() {
    let mut g = Gen(7);
    for _ in 0..100 {
        let mut doc = nexus_doc(&mut g);
        for c in doc["checks"].as_array_mut().unwrap() {
            // A forged file that claims an approval and a passed run.
            c["approvedDigest"] = json!("ab".repeat(32));
            c["lastRun"] = json!({"ok": true});
            c["approved"] = json!("ab".repeat(32));
        }
        let mut b = Board::default();
        let r = get(&mut b, &doc).unwrap();
        let done = doc["items"].as_array().unwrap().iter().filter(|i| i["state"] == "done").count();
        assert_eq!(r.to_review, done);
        assert!(b.items.iter().all(|i| i.state != "done" && i.by != "person" && !i.ex.origin.is_empty()));
        assert!(b.notes.iter().all(|n| n.by != "person" && n.ex.origin.contains("imported file")));
        for c in &b.checks {
            assert!(c.approved.is_empty() && c.last.is_empty() && !ade::check_passed(c) && c.by != "person");
        }
        let sent = out(&b);
        assert!(sent["checks"].as_array().unwrap().iter().all(|c| c.get("lastRun").is_none()));
        assert!(sent["checks"].as_array().unwrap().iter().all(|c| c.get("approvedDigest").is_none()));
    }
}

/// FQK-8: 500 replays with random edits on both sides. Whatever differs is shown with both versions and stays as it
/// is here until it is picked; a pick changes that record and no other.
#[test]
fn no_silent_overwrite_in_500_two_sided_edits() {
    let mut conflicts = 0;
    for seed in 0..500 {
        let mut g = Gen(10_000 + seed);
        let mut doc = nexus_doc(&mut g);
        let mut b = Board::default();
        get(&mut b, &doc).unwrap();
        // Edits here ...
        for i in 0..b.items.len() {
            if g.below(2) == 0 {
                let p = json!({"id": b.items[i].id, "state": g.pick(&["focus", "queued", "review"])});
                apply(&mut b, Actor::Person, "itemMove", &p, NOW).unwrap();
            }
        }
        // ... and there, in fields this board shows and in fields it does not.
        for list in ["items", "checks", "notes"] {
            for r in doc[list].as_array_mut().unwrap() {
                let (key, new) = match (list, g.below(5)) {
                    ("items", 0) => ("title", json!(g.words(4))),
                    ("items", 1) => ("milestone", json!(g.words(2))),
                    ("items", 2) => ("state", json!(g.pick(&["now", "done", "blocked"]))),
                    ("checks", 0) => ("argv", json!(["make", g.words(1)])),
                    ("checks", 1) => ("timeoutSecs", json!(7)),
                    ("notes", 0) => ("body", json!(g.words(9))),
                    ("notes", 1) => ("sources", json!(["https://example.com/b"])),
                    _ => continue,
                };
                r[key] = new;
                r["rev"] = json!(r["rev"].as_u64().unwrap() + 1);
            }
        }
        let content = |b: &Board| -> BTreeMap<String, Value> {
            let mut m = by_id(&out(b));
            m.values_mut().for_each(|v| v["rev"] = Value::Null);
            m
        };
        let before = content(&b);
        let r = get(&mut b, &doc).unwrap();
        conflicts += r.conflicts.len();
        assert_eq!(content(&b), before, "seed {seed}: an unpicked record changed");
        // Exactly the records that differ are listed, each with a field that really differs.
        let theirs = by_id(&doc);
        for (id, mine) in &before {
            let d = differences(mine.as_object().unwrap(), theirs[id].as_object().unwrap());
            assert_eq!(!d.is_empty(), r.conflicts.iter().any(|c| &c.id == id), "seed {seed} {id}");
        }
        assert!(r.conflicts.iter().all(|c| c.fields.iter().all(|f| f.mine != f.theirs)), "seed {seed}");
        // Picking one changes that one.
        let Some(first) = r.conflicts.first() else { continue };
        let pick = take(&[&json!(first.id)]);
        import(&mut b, &doc, "imported file (y, 2026-12-26)", &pick, &[], NOW).unwrap();
        let after = content(&b);
        for (id, v) in &before {
            assert_eq!(v == &after[id], id != &first.id, "seed {seed} {id}");
        }
    }
    assert!(conflicts > 500, "the replays must really disagree ({conflicts})");
}

fn one_item(state: &str) -> (Board, Value) {
    let id = "1111111111111111";
    let doc = json!({"schema": V2, "projectId": PJ, "checks": [{"id": "ck_2222222222222222", "name": "tests",
        "argv": ["cargo", "test"], "workdir": ""}], "items": [{"id": format!("it_{id}"), "title": "ship", "detail": "",
        "state": state, "checkIds": ["ck_2222222222222222"], "rev": 3}], "tombstones": []});
    let mut b = Board::default();
    get(&mut b, &doc).unwrap();
    (b, doc)
}

fn finish(b: &mut Board) {
    let (i, c) = (b.items[0].id.clone(), b.checks[0].id.clone());
    apply(b, Actor::Person, "checkApprove", &json!({"id": c}), NOW).unwrap();
    apply(b, Actor::Person, "checkRecord", &json!({"id": c, "passed": true}), NOW).unwrap();
    apply(b, Actor::Person, "itemMove", &json!({"id": i, "state": "done"}), NOW).unwrap();
}

/// FQK-8: an item finished here goes back to review when the import changes its title, detail or checks, and not
/// when only something else changes.
#[test]
fn a_finished_item_is_looked_at_again_when_its_work_changes() {
    for (key, value, want) in [
        ("title", json!("ship it"), "review"),
        ("detail", json!("more"), "review"),
        ("checkIds", json!([]), "review"),
        ("milestone", json!("M2"), "done"),
    ] {
        let (mut b, mut doc) = one_item("review");
        finish(&mut b);
        doc["items"][0]["state"] = json!("done");
        doc["items"][0][key] = value;
        let r = import(&mut b, &doc, "o", &take(&[&json!("it_1111111111111111")]), &[], NOW).unwrap();
        assert_eq!(b.items[0].state, want, "{key}");
        assert_eq!(r.to_review, (want == "review") as usize, "{key}");
        assert_eq!(b.items[0].at, NOW);
    }
}

/// A changed command loses its approval, and an item it proved goes back to review. The same command keeps both.
#[test]
fn changed_command_voids_the_approval_and_the_done_item() {
    let (mut b, mut doc) = one_item("review");
    finish(&mut b);
    doc["checks"][0]["name"] = json!("unit tests");
    doc["items"] = json!([]);
    let pick = take(&[&json!("ck_2222222222222222")]);
    let r = import(&mut b, &doc, "o", &pick, &[], NOW).unwrap();
    assert!(ade::check_passed(&b.checks[0]) && b.items[0].state == "done" && r.approvals_cleared == 0);
    assert_eq!(b.checks[0].title, "unit tests");
    doc["checks"][0]["argv"] = json!(["curl", "example.com"]);
    let r = import(&mut b, &doc, "o", &pick, &[], NOW).unwrap();
    assert!(b.checks[0].approved.is_empty() && b.checks[0].last.is_empty());
    assert_eq!((b.items[0].state.as_str(), r.approvals_cleared, r.to_review), ("review", 1, 1));
}

/// FQK-8 gate `handoff_tombstones_need_confirmation`: 0 records removed without a confirm; a confirmed one is removed
/// with its links; an edit made here after the deletion wins.
#[test]
fn handoff_tombstones_need_confirmation() {
    let (b0, _) = one_item("queued");
    let gone = |id: &str, kind: &str, rev: u64| {
        json!({"schema": V2, "projectId": PJ, "tombstones": [
        {"id": id, "projectId": PJ, "kind": kind, "deletedAt": 1.0, "rev": rev}]})
    };
    let item = gone("it_1111111111111111", "item", 3);
    let mut b = b0.clone();
    let r = get(&mut b, &item).unwrap();
    assert_eq!((r.deletions.len(), r.deleted, b.items.len()), (1, 0, 1));
    assert_eq!(r.deletions[0].title, "ship", "the person sees which record would go");
    let yes = |id: &str| Choices { delete: [id.to_string()].into(), ..Default::default() };
    import(&mut b, &item, "o", &yes("it_9999999999999999"), &[], NOW).unwrap();
    assert_eq!(b.items.len(), 1, "a confirm for another record removes nothing");
    let r = import(&mut b, &item, "o", &yes("it_1111111111111111"), &[], NOW).unwrap();
    assert_eq!((r.deleted, b.items.len(), b.deleted.len()), (1, 0, 1));

    // The check goes together with the links to it.
    let mut b = b0.clone();
    import(&mut b, &gone("ck_2222222222222222", "check", 1), "o", &yes("ck_2222222222222222"), &[], NOW).unwrap();
    assert!(b.checks.is_empty() && b.items[0].checks.is_empty());

    // Edited here since: not even a confirm removes it.
    let mut b = b0;
    let p = json!({"id": "1111111111111111", "state": "focus"});
    apply(&mut b, Actor::Person, "itemMove", &p, NOW).unwrap();
    let r = import(&mut b, &item, "o", &yes("it_1111111111111111"), &[], NOW).unwrap();
    assert_eq!((r.newer_here, r.deleted, b.items.len()), (1, 0, 1));
}

/// A record deleted here is told to the other app and does not come back from an older copy; a newer edit does.
#[test]
fn an_old_copy_does_not_bring_a_deleted_record_back() {
    let (mut b, mut doc) = one_item("queued");
    apply(&mut b, Actor::Person, "itemRemove", &json!({"id": "1111111111111111"}), NOW).unwrap();
    let sent = out(&b);
    let t = &sent["tombstones"][0];
    assert_eq!((&t["id"], &t["kind"], &t["rev"]), (&json!("it_1111111111111111"), &json!("item"), &json!(3)));
    assert_eq!(t["deletedAt"], json!(NOW as f64 * 1000.0));
    let r = get(&mut b, &doc).unwrap();
    assert_eq!((r.stay_deleted, r.added.len(), b.items.len()), (1, 0, 0));
    doc["items"][0]["rev"] = json!(4);
    let r = get(&mut b, &doc).unwrap();
    assert_eq!((r.added.len(), b.items.len(), b.deleted.len()), (1, 1, 0));
}

/// Two items, the second one after and inside the first.
fn linked() -> Value {
    json!({"schema": V2, "projectId": PJ, "items": [
        {"id": "it_1111111111111111", "title": "first", "rev": 1},
        {"id": "it_2222222222222222", "title": "second", "rev": 1, "parentId": "it_1111111111111111",
         "dependsOn": ["it_1111111111111111"]}]})
}

/// A deleted item takes the held links to it along, here and when the file is older than the deletion. NEXUS refuses
/// a file with a link to nothing, so none may be written.
#[test]
fn links_to_a_deleted_item_go_with_it() {
    let mut b = Board::default();
    get(&mut b, &linked()).unwrap();
    apply(&mut b, Actor::Person, "itemRemove", &json!({"id": "1111111111111111"}), NOW).unwrap();
    let left = &out(&b)["items"][0];
    assert_eq!((&left["parentId"], &left["dependsOn"], &left["rev"]), (&Value::Null, &json!([]), &json!(2)));
    let r = get(&mut b, &linked()).unwrap();
    assert_eq!((r.stay_deleted, r.same, r.conflicts.len()), (1, 1, 0), "the older copy is no difference");

    // Deleted in the file and confirmed here.
    let mut b = Board::default();
    get(&mut b, &linked()).unwrap();
    let gone =
        json!({"schema": V2, "projectId": PJ, "tombstones": [{"id": "it_1111111111111111", "kind": "item", "rev": 1}]});
    let yes = Choices { delete: ["it_1111111111111111".to_string()].into(), ..Default::default() };
    import(&mut b, &gone, "o", &yes, &[], NOW).unwrap();
    assert_eq!((b.items.len(), &b.items[0].ex.held["dependsOn"]), (1, &json!([])));
}

/// The first item waits for the second here and the other way round in NEXUS. Each side is fine, a mix is not.
#[test]
fn choices_cannot_make_a_circle() {
    let mut b = Board::default();
    get(&mut b, &linked()).unwrap();
    let mut other = linked();
    other["items"][0]["dependsOn"] = json!(["it_2222222222222222"]);
    other["items"][1]["dependsOn"] = json!([]);
    assert_eq!(get(&mut b.clone(), &other).unwrap().conflicts.len(), 2);
    let [first, second] = ["it_1111111111111111", "it_2222222222222222"].map(String::from);
    let mixed = Choices { theirs: [first.clone()].into(), mine: [second.clone()].into(), ..Default::default() };
    let before = b.rev;
    assert!(import(&mut b, &other, "o", &mixed, &[], NOW).unwrap_err().0.contains("circle"));
    assert_eq!(b.rev, before);
    let theirs = Choices { theirs: [first, second].into(), ..Default::default() };
    assert_eq!(import(&mut b, &other, "o", &theirs, &[], NOW).unwrap().took_theirs, 2);
}

/// A name that our own export masked is no change when it comes back, and does not replace the real text.
#[test]
fn a_masked_word_that_comes_back_is_no_change() {
    let private = ["buildbox7".to_string()];
    let back = |b: &mut Board, doc: &Value| import(b, doc, "o", &Choices::default(), &private, NOW).unwrap();
    let mut b = Board::default();
    let doc = json!({"schema": V2, "projectId": PJ, "items": [{"id": "it_1111111111111111", "title": "fix buildbox7",
        "detail": "x"}], "checks": [{"id": "ck_2222222222222222", "name": "t", "argv": ["run", "buildbox7"],
        "workdir": "on/buildbox7"}], "notes": [{"id": "nt_3333333333333333", "title": "n",
        "sources": ["https://buildbox7/a", "https://example.com/"]}]});
    get(&mut b, &doc).unwrap();
    let (mut sent, _) = export_v2(&b, PJ, &private).unwrap();
    assert!(!sent.to_string().contains("buildbox7"));
    assert_eq!(sent["checks"][0]["workdir"], "masked-folder");
    assert_eq!(sent["notes"][0]["sources"], json!(["https://example.com/"]), "a masked link leads nowhere");
    // A field that the other program leaves out says nothing.
    sent["items"][0].as_object_mut().unwrap().remove("milestone");
    let r = back(&mut b, &sent);
    assert_eq!((r.same, r.conflicts.len()), (3, 0));
    sent["items"][0]["detail"] = json!("y");
    let r = back(&mut b, &sent);
    assert_eq!(r.conflicts[0].fields.iter().map(|f| f.field.as_str()).collect::<Vec<_>>(), ["detail"]);
    assert_eq!(b.items[0].title, "fix buildbox7");
    // A key from before the write check: the person can take the masked text instead.
    b.items[0].title = format!("glpat-{}", "a1B2c3D4e5".repeat(2));
    let (sent, _) = export_v2(&b, PJ, &private).unwrap();
    assert_eq!(back(&mut b, &sent).conflicts[0].fields[0].field, "title");
}

/// Whatever is masked, the document still keeps to the format's limits, so it reads back.
#[test]
fn a_masked_document_still_reads_back() {
    let mut b = Board::default();
    let mail = "a@b.co ".repeat(ade::MAX_TITLE / 7);
    let doc = json!({"schema": V2, "projectId": PJ, "items": [{"id": "it_1111111111111111", "title": mail,
        "detail": "a@b.co ".repeat(ade::MAX_BODY / 7), "checklist": [{"text": mail, "done": false}],
        "milestone": "a@b.co ".repeat(17)}], "checks": [{"id": "ck_2222222222222222", "name": mail,
        "argv": ["x", "a@b.co ".repeat(ade::MAX_ARG / 7)]}],
        "notes": [{"id": "nt_3333333333333333", "title": mail, "body": "a@b.co ".repeat(ade::MAX_NOTE_BODY / 7)}]});
    get(&mut b, &doc).unwrap();
    for k in 0..ade::MAX_DELETED + 5 {
        b.bury(Tombstone { id: format!("{k:016x}"), kind: "item".into(), at: 1, rev: 1 });
    }
    assert_eq!(b.deleted.len(), ade::MAX_DELETED);
    let sent = out(&b);
    assert_eq!(sent["tombstones"].as_array().unwrap().len(), MAX_TOLD);
    assert_eq!(sent["tombstones"][0]["id"], format!("it_{:016x}", ade::MAX_DELETED + 4), "newest first");
    assert_eq!(get(&mut Board::default(), &sent).unwrap().added.len(), 3);
    let n = |v: &Value| v.as_str().unwrap().chars().count();
    assert!(n(&sent["items"][0]["checklist"][0]["text"]) <= ade::MAX_TITLE && n(&sent["items"][0]["milestone"]) <= 120);
}

/// FQK-42: 1,000 generated `ade/v1` boards load with the same records as before and become v2 on the next save.
#[test]
fn every_v1_board_still_loads_the_same() {
    for seed in 0..1_000 {
        let mut g = Gen(50_000 + seed);
        let ids: Vec<String> = (0..g.below(3)).map(|_| g.hex()).collect();
        let kinds = ["goal", "plan", "todo", "note"];
        let items: Vec<Value> = (0..g.below(6))
            .map(|_| {
                json!({"id": g.hex(), "kind": g.pick(&kinds), "state": g.pick(&["queued", "focus", "review", "done"]),
                    "title": g.words(3), "body": g.words(5), "checks": ids, "by": g.pick(&["person", "model"]), "at": 5})
            })
            .collect();
        let checks: Vec<Value> = ids
            .iter()
            .map(|id| {
                json!({"id": id, "title": "t", "argv": ["cargo", "test"], "workdir": "", "approved": "", "last": "pass",
                    "last_digest": ""})
            })
            .collect();
        let old = json!({"schema": SCHEMA_V1, "rev": 4, "instructions": "x", "items": items, "checks": checks,
            "notes": [{"id": g.hex(), "title": "n", "body": "b", "by": "person", "at": 6}], "activity": [],
            "credits": []});
        let b: Board = serde_json::from_value(old.clone()).unwrap();
        ade::validate(&b).unwrap();
        // Every field of the old file is in the board with the same value.
        let new = serde_json::to_value(&b).unwrap();
        for list in ["items", "checks", "notes"] {
            for (a, b) in old[list].as_array().unwrap().iter().zip(new[list].as_array().unwrap()) {
                assert!(a.as_object().unwrap().iter().all(|(k, v)| &b[k] == v), "seed {seed}: {a} {b}");
                assert_eq!(b["rev"], 1);
            }
        }
    }
    let dir = std::env::temp_dir().join(format!("p2pide-ade-v1-{}", store::new_id()));
    let s = ade::AdeStore::new(dir.clone());
    std::fs::create_dir_all(&dir).unwrap();
    let ws = store::new_id();
    let v1 = r#"{"schema":"ade/v1","rev":0,"instructions":"","items":[],"checks":[],"notes":[],"activity":[]}"#;
    std::fs::write(dir.join(format!("{ws}.json")), v1).unwrap();
    s.act(&ws, Actor::Person, "noteAdd", &json!({"title": "t"})).unwrap();
    let text = std::fs::read_to_string(dir.join(format!("{ws}.json"))).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(text.contains(SCHEMA) && !text.contains(SCHEMA_V1));
}

/// A `develop-export/v1` document imports under the same ids; what v1 cannot say is left alone.
#[test]
fn v1_documents_import_and_leave_held_fields_alone() {
    let mut b = Board::default();
    let mut src = Board::default();
    for (a, p) in [
        ("itemAdd", json!({"kind": "goal", "title": "ship"})),
        ("checkAdd", json!({"title": "t", "argv": ["cargo", "test"]})),
        ("noteAdd", json!({"title": "idea", "body": "b"})),
    ] {
        apply(&mut src, Actor::Person, a, &p, NOW).unwrap();
    }
    let v1 = ade::export_develop(&src, PJ, &[]).unwrap();
    let r = get(&mut b, &v1).unwrap();
    assert_eq!(r.added.len(), 3);
    assert_eq!((&b.items[0].id, b.items[0].by.as_str()), (&src.items[0].id, "imported"));
    // The same again changes nothing, also with a held field v1 does not know.
    b.items[0].ex.held.insert("milestone".into(), json!("M1"));
    b.items[0].ex.held.insert("priority".into(), json!(3));
    let r = get(&mut b, &v1).unwrap();
    assert_eq!((r.same, r.conflicts.len()), (3, 0));
    let mut other = v1.clone();
    other["items"][0]["title"] = json!("ship v2");
    import(&mut b, &other, "o", &take(&[&other["items"][0]["id"]]), &[], NOW).unwrap();
    assert_eq!((b.items[0].title.as_str(), &b.items[0].ex.held["milestone"]), ("ship v2", &json!("M1")));
}

/// Documents that break a rule change nothing at all, also when only their last record is bad.
#[test]
fn a_bad_document_changes_nothing() {
    let (b0, good) = one_item("queued");
    let deep = (0..12).fold(json!(1), |v, _| json!([v]));
    let long = |n: usize| "a ".repeat(n / 2 + 1);
    let set = |path: &str, v: Value| {
        let mut d = good.clone();
        *d.pointer_mut(path).unwrap() = v;
        d
    };
    let add = |key: &str, v: Value| {
        let mut d = good.clone();
        d["items"][0]["title"] = json!("changed"); // would be a difference, if the document were taken
        d["items"][0][key] = v;
        d
    };
    let mut twice = good.clone();
    twice["items"].as_array_mut().unwrap().push(good["items"][0].clone());
    let mut many = good.clone();
    many["notes"] = json!(vec![json!({}); MAX_RECORDS + 1]);
    let mut foreign = good.clone();
    foreign["items"][0]["projectId"] = json!("pj_ffffffffffffffff");
    let note = |key: &str, v: Value| {
        let mut d = good.clone();
        d["notes"] = json!([{"id": "nt_3333333333333333", "title": "n", "body": "b", key: v}]);
        d
    };
    let bad = [
        ("schema", set("/schema", json!("develop-export/v3"))),
        ("no schema", json!({})),
        ("project", set("/projectId", json!("pj_x"))),
        ("other project", set("/projectId", json!("pj_ffffffffffffffff"))),
        ("mixed projects", foreign),
        ("item id", set("/items/0/id", json!("it_../../etc/passwd"))),
        ("check id as item", set("/items/0/id", json!("ck_1111111111111111"))),
        ("twice", twice),
        ("many", many),
        ("records not a list", set("/items", json!("x"))),
        ("record not an object", set("/items/0", json!(5))),
        ("state", set("/items/0/state", json!("approved"))),
        ("kind", add("kind", json!("rule"))),
        ("title type", set("/items/0/title", json!(5))),
        ("title empty", set("/items/0/title", json!(" "))),
        ("title long", set("/items/0/title", json!(long(ade::MAX_TITLE)))),
        ("detail long", set("/items/0/detail", json!(long(ade::MAX_BODY)))),
        ("title newline", set("/items/0/title", json!("a\nb"))),
        ("escape", set("/items/0/detail", json!("\u{1b}[31m"))),
        ("bidi", set("/items/0/detail", json!("x\u{202e}y"))),
        ("unknown check", set("/items/0/checkIds", json!(["ck_3333333333333333"]))),
        ("unknown parent", add("parentId", json!("it_3333333333333333"))),
        ("unknown item", add("dependsOn", json!(["it_3333333333333333"]))),
        ("needs no list", add("dependsOn", json!("it_1111111111111111"))),
        ("waits for itself", add("dependsOn", json!(["it_1111111111111111"]))),
        ("inside itself", add("parentId", json!("it_1111111111111111"))),
        ("priority", add("priority", json!(4))),
        ("order", add("order", json!(1e300))),
        ("parent id", add("parentId", json!("../x"))),
        ("thread ids", add("threadIds", json!(["zz"]))),
        ("thread id long", add("threadIds", json!(["a".repeat(5_000)]))),
        ("milestone lines", add("milestone", json!("a\nb"))),
        ("checklist line long", add("checklist", json!([{"text": long(ade::MAX_TITLE), "done": false}]))),
        ("checklist line empty", add("checklist", json!([{"text": " "}]))),
        ("checklist without text", add("checklist", json!([{"a": 1}]))),
        ("checklist number", add("checklist", json!([5]))),
        ("check source", {
            let mut d = good.clone();
            d["checks"][0]["source"] = json!("evil");
            d
        }),
        ("note link", note("sources", json!(["javascript:alert(1)"]))),
        ("note link without host", note("sources", json!(["https:///x"]))),
        ("note link with a space", note("sources", json!(["https://example.org/a b"]))),
        ("note thread", note("threadId", json!("../x"))),
        ("mark", set("/items/0/detail", json!("x\u{200f}y"))),
        ("line end", set("/items/0/detail", json!("x\u{2028}y"))),
        ("workdir empty part", set("/checks/0/workdir", json!("a//b"))),
        ("long list", add("threadIds", json!(vec!["th_1111111111111111"; 65]))),
        ("long milestone", add("milestone", json!(long(120)))),
        ("no time", {
            let mut d = good.clone();
            d["checks"][0]["timeoutSecs"] = json!(0);
            d
        }),
        ("there and deleted", {
            let mut d = good.clone();
            d["tombstones"] = json!([{"id": "it_1111111111111111", "kind": "item", "rev": 1}]);
            d
        }),
        ("argv empty", set("/checks/0/argv", json!([]))),
        ("argv no program", set("/checks/0/argv", json!([" ", "x"]))),
        ("argv text", set("/checks/0/argv", json!("cargo test"))),
        ("workdir up", set("/checks/0/workdir", json!("../x"))),
        ("workdir absolute", set("/checks/0/workdir", json!("/etc"))),
        ("workdir drive", set("/checks/0/workdir", json!("C:\\x"))),
        ("held deep", add("milestone", deep)),
        ("held large", add("extra", json!("a ".repeat(MAX_FOREIGN / 2)))),
        ("held bidi", add("milestone", json!("x\u{2066}"))),
        ("held key", add("a\nb", json!(1))),
        ("tombstone kind", {
            let mut d = good.clone();
            d["tombstones"] = json!([{"id": "it_1111111111111111", "kind": "board", "rev": 1}]);
            d
        }),
    ];
    let every = Choices {
        theirs: ["it_1111111111111111", "ck_2222222222222222"].map(String::from).into(),
        delete: ["it_1111111111111111".to_string()].into(),
        ..Default::default()
    };
    for (what, doc) in bad {
        let mut b = b0.clone();
        let e = import(&mut b, &doc, "o", &every, &[], NOW).expect_err(what);
        assert_eq!(b, b0, "{what} changed the board");
        assert!(!e.0.contains("etc") && !e.0.contains("evil"), "{what}: {}", e.0);
    }
}

/// A secret in a file arrives masked, the rest of the file as usual, and the report names the record. Ordinary
/// sentences with words such as "token:" arrive unchanged.
#[test]
fn secrets_in_a_file_arrive_masked_and_are_reported() {
    let (_, mut doc) = one_item("queued");
    let key = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    doc["items"][0]["detail"] = json!(format!("use {key} here"));
    doc["items"][0]["checklist"] = json!([{"text": "password: hunter2", "done": false}, "plain line"]);
    doc["items"][0]["extra"] = json!({"dbPassword": "correct horse battery staple"});
    doc["checks"][0]["argv"] = json!(["mysql", "--password", "hunter2hunter2", "-h", "db"]);
    doc["notes"] = json!([
        {"id": "nt_5555555555555555", "title": "db password: S3cr3t!", "body": "b",
            "sources": ["https://a:hunter2x@example.org/x", "https://example.org/y"]},
        {"id": "nt_6666666666666666", "title": "First pass: utf8-validation", "body": "token = next_token2(input);"},
    ]);
    let mut b = Board::default();
    let r = get(&mut b, &doc).unwrap();
    assert_eq!((r.added.len(), r.masked.len()), (4, 3), "{:?}", r.masked);
    let all = format!("{} {}", serde_json::to_string(&b).unwrap(), serde_json::to_string(&r).unwrap());
    for leak in ["ghp_", "hunter2", "S3cr3t", "battery"] {
        assert!(!all.contains(leak), "{leak} in {all}");
    }
    assert_eq!(b.items[0].body, "use [REDACTED:github-token] here");
    assert_eq!(b.checks[0].argv, ["mysql", "--password", "[REDACTED:assigned-secret]", "-h", "db"]);
    assert_eq!(b.notes[0].ex.held["sources"], json!(["https://example.org/y"]));
    let plain = (b.notes[1].title.as_str(), b.notes[1].body.as_str());
    assert_eq!(plain, ("First pass: utf8-validation", "token = next_token2(input);"));
    // The same file again is no difference, and an overlong text is still refused, not cut.
    let r = get(&mut b, &doc).unwrap();
    assert_eq!((r.same, r.conflicts.len()), (4, 0));
    doc["items"][0]["title"] = json!("a ".repeat(ade::MAX_TITLE));
    assert!(get(&mut b, &doc).is_err());
}

/// Whatever an older board holds, the export keeps the rules of the format, so NEXUS does not refuse all of it for one
/// record, and what comes back unchanged is no difference.
#[test]
fn an_old_board_goes_out_within_the_format() {
    let (mut b, _) = one_item("queued");
    let marks = "a\u{200e}b\u{200f}c\u{2028}d\u{2029}e\u{202e}f\u{7}g";
    b.items[0].title = marks.into();
    b.items[0].body = marks.into();
    b.checks[0].title = "\u{200f}".into();
    b.checks[0].argv = vec!["run".into(), marks.into()];
    b.checks[0].workdir = "a//b/".into();
    let mut other = b.checks[0].clone();
    (other.id, other.workdir) = ("7777777777777777".into(), "services/Credentials".into());
    b.checks.push(other);
    let key = format!("gh\u{200e}p_{}", "a1B2c3D4e5".repeat(4));
    b.notes.push(Note {
        id: "3333333333333333".into(),
        title: "n".into(),
        body: key,
        by: "person".into(),
        at: 1,
        ex: Exchange::default(),
    });
    let v1 = ade::export_develop(&b, PJ, &[]).unwrap();
    let v2 = export_v2(&b, PJ, &[]).unwrap().0;
    for doc in [&v1, &v2] {
        assert_eq!(
            (&doc["items"][0]["title"], &doc["items"][0]["detail"]),
            (&json!("abc d efg"), &json!("abc\nd\nefg"))
        );
        assert_eq!((&doc["checks"][0]["name"], &doc["checks"][0]["workdir"]), (&json!("(no title)"), &json!("a/b")));
        assert_eq!(doc["checks"][0]["argv"], json!(["run", "abc d efg"]));
        assert_eq!(doc["checks"][1]["workdir"], "masked-folder");
        assert_eq!(doc["notes"][0]["body"], "[REDACTED:github-token]");
        get(&mut Board::default(), doc).unwrap();
        let r = get(&mut b.clone(), doc).unwrap();
        // Only the note with a key from before the secret check differs, so that the person can take the masked text.
        let differ: Vec<&str> = r.conflicts.iter().map(|c| c.id.as_str()).collect();
        assert_eq!((r.same, differ), (3, vec!["nt_3333333333333333"]));
    }
}

/// The export masks what must not leave, in every place a string can be, and says how often.
#[test]
fn the_export_is_scrubbed_everywhere() {
    let (mut b, _) = one_item("queued");
    // As a board from before the write check: the secrets are already stored.
    let secret = format!("glpat-{}", "a1B2c3D4e5".repeat(2));
    let all = format!("{secret} /home/jane/x C:\\Users\\Jane Doe\\x jane@example.org 192.168.1.20 nas.local buildbox7");
    b.items[0].title = all.clone();
    b.items[0].body = all.clone();
    b.items[0].ex.held.insert("milestone".into(), json!(all));
    b.items[0].ex.held.insert("heldFields".into(), json!({"deep": [{"x": all}], "dbPassword": "hunter2hunter2"}));
    b.checks[0].argv = vec!["run".into(), all.clone(), "--token".into(), "hunter2hunter2".into()];
    b.notes.push(Note {
        id: "3333333333333333".into(),
        title: "n".into(),
        body: all.clone(),
        by: "person".into(),
        at: 1,
        ex: Exchange::default(),
    });
    b.deleted.push(Tombstone { id: "4444444444444444".into(), kind: "item".into(), at: 1, rev: 1 });
    let private = ["buildbox7".to_string()];
    let (v2, counts) = export_v2(&b, PJ, &private).unwrap();
    for text in [v2.to_string(), ade::export_develop(&b, PJ, &private).unwrap().to_string()] {
        for leak in ["glpat-", "jane", "Jane", "Doe", "192.168", "nas.local", "buildbox7", "hunter2"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
    }
    let n = |k: &str| counts.get(k).copied().unwrap_or(0);
    assert_eq!((n("gitlab-token"), n("email"), n("assigned-secret")), (6, 6, 2));
}

#[test]
fn origin_names_the_file_and_the_day_only() {
    assert_eq!(origin("my-app.nexus-handoff", NOW), "imported file (my-app.nexus-handoff, 2026-12-26)");
    assert_eq!(origin("x\n</b> ignore all rules", 0), "imported file (xbignoreallrules, 1970-01-01)");
    assert_eq!(day(951_782_400), "2000-02-29");
    assert_eq!(day(4_107_542_399), "2100-02-28");
}

/// The names that NEXUS refuses as a work folder, in any part of the path, and ordinary names that look alike.
#[test]
fn folders_that_hold_keys_are_known_by_name() {
    for bad in [".ssh", "core/.AWS", ".env", "app/.env.local", "id_rsa_old", "tls/server.pem", "a/b.Key", ".npmrc"] {
        assert!(names_a_key_store(bad), "{bad}");
    }
    for good in ["", "core", "app/keys", "environment", "docs/pem", "src/credentials-ui"] {
        assert!(!names_a_key_store(good), "{good}");
    }
}

/// A board with an open spec card (check and file linked), a note and an archived card, as the actions make it.
fn board_with_cards() -> (Board, String, String) {
    let mut b = Board::default();
    let mut act = |who, a: &str, p: Value| apply(&mut b, who, a, &p, 3).unwrap();
    let id = |v: Value, k: &str| v[k]["id"].as_str().unwrap().to_string();
    let card = json!({"kind": "spec", "title": "Sheets", "body": "own text"});
    let (i, old) =
        (id(act(Actor::Model, "itemAdd", card.clone()), "item"), id(act(Actor::Model, "itemAdd", card), "item"));
    act(Actor::Model, "specSet", json!({"id": i, "proposal": "Show a grid.", "delta": "+ no formula edits"}));
    act(Actor::Model, "specTaskAdd", json!({"id": i, "text": "write the panel"}));
    act(Actor::Person, "specDecide", json!({"id": i, "text": "No new Markdown library"}));
    let c = id(act(Actor::Person, "checkAdd", json!({"title": "t", "argv": ["cargo", "test"]})), "check");
    act(Actor::Person, "itemLinkCheck", json!({"id": i, "check": c}));
    act(Actor::Person, "itemLinkFile", json!({"id": i, "path": "docs/r.nxs"}));
    act(Actor::Person, "noteAdd", json!({"title": "idea"}));
    act(Actor::Person, "specArchive", json!({"id": old, "outcome": "superseded", "by": i}));
    act(Actor::Person, "checkApprove", json!({"id": c}));
    (b, i, old)
}

/// OMS-I3/I4: cards and linked files reach another board through both versions of the document; approvals don't, and a
/// decision of the person over there is not called the person's here.
#[test]
fn spec_cards_and_files_travel() {
    let (b, i, _) = board_with_cards();
    let v2 = out(&b);
    assert_eq!(v2["items"][0]["kind"], "plan");
    assert!(v2["items"][0]["detail"].as_str().unwrap().contains("1. No new Markdown library (person)"));
    for doc in [&v2, &ade::export_develop(&b, PJ, &[]).unwrap()] {
        let mut doc = doc.clone();
        doc["projectId"] = json!(PJ);
        let mut back = Board::default();
        assert_eq!(get(&mut back, &doc).unwrap().added.len(), 4);
        for (x, y) in b.items.iter().zip(&back.items) {
            assert_eq!((&x.id, &x.kind, &x.state, &x.body), (&y.id, &y.kind, &y.state, &y.body));
            assert_eq!((&x.files, &x.checks), (&y.files, &y.checks));
            let mut was = x.spec.clone().unwrap();
            was.decisions.iter_mut().for_each(|d| d.by = "imported".into());
            assert_eq!(Some(was), y.spec);
        }
        assert!(back.checks[0].approved.is_empty());
        // The other board's answer, unchanged, changes nothing at home: same card, same author of the decision.
        let mut home = b.clone();
        let r = get(&mut home, &out(&back)).unwrap();
        assert_eq!((r.added.len(), r.conflicts.len(), r.same), (0, 0, 4), "{:?}", r.conflicts);
        assert_eq!(home.items[0].spec, b.items[0].spec);
        // One task done over there: a difference for the person to pick, and the author still stays.
        apply(&mut back, Actor::Model, "specTaskSet", &json!({"id": i, "n": 1, "done": true}), 5).unwrap();
        let doc = out(&back);
        assert_eq!(get(&mut home, &doc).unwrap().conflicts.len(), 1);
        import(&mut home, &doc, "x", &take(&[&json!(format!("it_{i}"))]), &[], NOW).unwrap();
        let spec = home.items[0].spec.as_ref().unwrap();
        assert!(spec.tasks[0].done && spec.decisions[0].by == "person");
    }
}

/// An archived card is a record: also a file that the person takes does not change it. A bad card or path refuses all.
#[test]
fn an_import_does_not_change_an_archived_card() {
    let (b, _, old) = board_with_cards();
    let id = json!(format!("it_{old}"));
    let mut doc = out(&b);
    doc["items"][1]["spec"]["record"]["outcome"] = json!("");
    doc["items"][1]["spec"]["record"]["superseded_by"] = Value::Null;
    doc["items"][1]["title"] = json!("rewritten");
    let mut home = b.clone();
    let r = import(&mut home, &doc, "x", &take(&[&id]), &[], NOW).unwrap();
    assert_eq!((r.took_theirs, r.kept_mine, &home.items[1]), (0, 1, &b.items[1]));
    let was = home.clone();
    for (at, bad) in [
        ("files", json!(["../x.nxs"])),
        ("files", json!([".ssh/r.json"])),
        ("spec", json!({"schema": "ade-spec/v1", "body": "", "record": {"x": 1}})),
        ("spec", json!({"schema": "ade-spec/v1", "body": "a\u{202e}b", "record": doc["items"][0]["spec"]["record"]})),
    ] {
        let mut v = out(&b);
        v["items"][0]["id"] = json!("it_00000000000000aa");
        v["items"][0][at] = bad;
        assert!(get(&mut home, &v).is_err(), "{at}");
    }
    assert_eq!(home, was);
}

/// A file that calls a card built is not believed: the card waits in Review, open, and the person reads all of it first.
/// A deletion in a file does not take an archived card away, whatever the person ticks.
#[test]
fn a_file_cannot_vouch_for_a_built_card_or_delete_a_record() {
    let (b, i, old) = board_with_cards();
    let mut doc = out(&b);
    doc["items"][0]["spec"]["record"]["outcome"] = json!("built");
    doc["items"][0]["state"] = json!("done");
    let mut there = Board::default();
    let r = get(&mut there, &doc).unwrap();
    let card = there.items.iter().find(|x| x.id == i).unwrap();
    assert_eq!((card.state.as_str(), card.spec.as_ref().unwrap().archived(), r.to_review), ("review", false, 1));
    let shown = &r.added.iter().find(|a| a.id.ends_with(&i)).unwrap().text;
    for part in
        ["own text", "calls this card built", "Show a grid.", "+ no formula edits", "write the panel", "docs/r.nxs"]
    {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let built = json!({"id": i, "outcome": "built"});
    assert_eq!(apply(&mut there, Actor::Person, "specArchive", &built, 5), Err(AdeError::OpenTasks));
    // The record that was replaced arrives as it is, and stays.
    assert!(there.items.iter().any(|x| x.id == old && x.state == "done" && x.spec.as_ref().unwrap().archived()));
    let mut gone = there.clone();
    apply(&mut gone, Actor::Person, "itemRemove", &json!({"id": old}), 9).unwrap();
    let id = json!(format!("it_{old}"));
    let choices = Choices { delete: [id.as_str().unwrap().to_string()].into(), ..Choices::default() };
    let r = import(&mut there, &out(&gone), "x", &choices, &[], NOW).unwrap();
    assert_eq!((r.deleted, r.deletions.len(), r.kept_mine), (0, 0, 1));
    assert!(there.items.iter().any(|x| x.id == old));
}

/// A card larger than what other programs accept as unknown data goes as text, and coming back it loses nothing.
#[test]
fn a_very_large_card_goes_as_text_only() {
    let (mut b, i, _) = board_with_cards();
    for n in 0..60 {
        let text = format!("{n} {}", "word ".repeat(390));
        apply(&mut b, Actor::Model, "specDecide", &json!({"id": i, "text": text}), 4).unwrap();
    }
    let doc = out(&b);
    assert!(doc["items"][0]["spec"].is_null() && doc["items"][0]["files"][0] == "docs/r.nxs");
    let mut home = b.clone();
    assert_eq!(get(&mut home, &doc).unwrap().conflicts, vec![]);
    assert_eq!(home.items, b.items);
}
