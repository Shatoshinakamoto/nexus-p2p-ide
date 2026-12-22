#!/usr/bin/env python3
"""Do the tests notice when one check of the minimum scores is missing (NBS-51)?

Works on copies of the IDE core: one untouched copy that must pass, then one copy per check with that check taken out,
which must fail. The repository itself is not changed. Usage: mutants.py REPO WORKDIR
"""
import concurrent.futures, os, pathlib, re, shutil, subprocess, sys

repo, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
B, C = "src/bench_scores.rs", "src/client.rs"
MUTANTS = [
    ("untouched copy", None, "", ""),
    ("damaged settings count as no minimum", B,
     "let settings = self.settings().map_err(|e| e.message().to_string())?;", "let settings = self.settings().unwrap_or_default();"),
    ("a benchmark that nobody can check is dropped", B,
     'why.push(format!("{}: this gateway can\'t check a benchmark minimum", self.describe(f)));', ""),
    ("a second benchmark is dropped behind a gateway", B,
     'why.push(format!("{}: a gateway checks one benchmark per request", self.describe(f)));', ""),
    ("published claims pass when they must not count", B,
     "(_, View::Network) if entry.imported_milli > 0 =>", "(_, View::Network) if entry.imported_milli > 5000 =>"),
    ("any refusal proves that the gateway knows the field", B,
     'error_part(body, "message").as_deref() == Some(KNOWS)', 'error_part(body, "message").is_some()'),
    ("a name of two entries takes the first one", B, ".and_modify(|e| *e = None)", ".and_modify(|_| ())"),
    ("an unreadable scores file counts as met", B,
     'return Some(format!("{need}: {}", e.message()));', "return e.message().is_empty().then(String::new);"),
    ("results of this computer are shown for a remote model", B,
     "if here { self.measured(model).iter().collect() }", "if here || !model.is_empty() { self.measured(model).iter().collect() }"),
    ("the minimum is not put into the request", C,
     "if let Some(v) = &self.min_score {", "if let Some(v) = self.min_score.as_ref().filter(|_| false) {"),
    ("a class that was never set matches", B,
     "let Some(class) = &self.settings.hardware_class else {\n                    return Some(",
     "let Some(class) = &self.settings.hardware_class else {\n                    return self.describe(floor).is_empty().then(String::new);\n                    #[allow(unreachable_code)]\n                    return Some("),
]


def run(slot, item):
    """Builds one copy in its own folder and runs the test program; returns (name, exit code, last lines)."""
    name, file, old, new = item
    root = work / f"slot{slot}" / "core"
    for part in ("src", "tests"):
        shutil.rmtree(root / part, ignore_errors=True)
        shutil.copytree(repo / "core" / part, root / part)
    for part in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(repo / "core" / part, root / part)
    if file:
        text = (root / file).read_text(encoding="utf-8")
        assert text.count(old) == 1, f"{name}: the line is not there exactly once ({text.count(old)})"
        (root / file).write_text(text.replace(old, new), encoding="utf-8")
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / f"slot{slot}" / "target"), CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0", CARGO_INCREMENTAL="0")
    p = subprocess.run(["cargo", "test", "--locked", "--quiet", "--test", "bench_scores"], cwd=root, env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    failed = sorted(set(re.findall(r"^    ([a-z_0-9]+)$", p.stdout, re.M)))
    built = "error: could not compile" not in p.stdout
    return name, p.returncode, built, failed, p.stdout


slots = 3
for s in range(slots):
    d = work / f"slot{s}"
    (d / "core").mkdir(parents=True, exist_ok=True)
    if not (d / "target").exists():  # hard links: the compiled packages are reused and cost no space
        subprocess.run(["cp", "-al", str(repo / "core/target"), str(d / "target")], check=True)
        # The crate's own files must not stay shared: rustc writes them in place, so one copy would run another's build.
        for part in ("Cargo.toml", "Cargo.lock", "src", "tests"):
            src = repo / "core" / part
            (shutil.copytree if src.is_dir() else shutil.copy2)(src, d / "core" / part)
        subprocess.run(["cargo", "clean", "--quiet", "-p", "p2p-ide-core"], cwd=d / "core", check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(d / "target")))
bad = 0
with concurrent.futures.ThreadPoolExecutor(slots) as pool:
    free = list(range(slots))
    def job(item):
        slot = free.pop()
        try:
            return run(slot, item)
        finally:
            free.append(slot)
    for name, code, built, failed, out in pool.map(job, MUTANTS):
        want_pass = name == "untouched copy"
        ok = built and (code == 0) == want_pass
        bad += not ok
        print(("PASS " if ok else "FAIL ") + (f"{name}: all tests pass" if code == 0 else f"{name}: noticed by {', '.join(failed) or 'a build error'}"), flush=True)
        if not ok:
            print(out[-2500:])
print(f"{len(MUTANTS) - 1} checks taken out one at a time, {bad} problems")
sys.exit(bool(bad))
