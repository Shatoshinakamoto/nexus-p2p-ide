//! context.rs -- the chat context ring: a model's context window and how full the conversation is (HX-13).
//!
//! Purpose: Claude desktop and NEXUS Develop show how much of the model's context window a conversation uses. The
//! IDE does the same in Chat: the window comes from the gateway's Ollama-style `POST /api/show` (P2P-AI gateways
//! answer it from their own Ollama or from attached nodes' signed `model_info`), the usage is an estimate.
//! Plan: docs/roadmap/HYBRID-IDE-ADE-PLAN.md (HX-13); feature page docs/features/context-ring.md.
//!
//! Inputs: the untrusted `/api/show` answer from the gateway. Outputs: `Option<u64>` window size; [`estimate`].
//!
//! Security:
//!   - The answer is untrusted (a contributor node can report a wrong number, accepted risk in the gateway's
//!     node_model_info.go). The value is informational only: it is never used to cut, drop or route messages.
//!   - Only `model_info` keys shaped `<arch>.context_length` (arch `[a-z0-9_-]{1,32}`) and a `num_ctx <n>` line in
//!     `parameters` are read; numbers must be in `1..=MAX_WINDOW` (CWE-20, CWE-1284).
//!   - The body is capped by the caller ([`MAX_SHOW_BYTES`]) before parsing (CWE-400).
//!
//! Dependencies: `serde_json` (already pinned).
use serde::Serialize;
use serde_json::Value;

/// Largest answer read from `/api/show` (CWE-400). Ollama answers include the license text, so allow some room.
pub const MAX_SHOW_BYTES: u64 = 512 << 10;
/// Largest context window believed (16 Mi tokens); anything bigger is treated as unknown.
pub const MAX_WINDOW: u64 = 16 << 20;

fn arch_ok(a: &str) -> bool {
    (1..=32).contains(&a.len())
        && a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn in_range(n: u64) -> Option<u64> {
    (1..=MAX_WINDOW).contains(&n).then_some(n)
}

/// Reads the context window from an `/api/show` JSON answer.
///
/// Prefers the effective `num_ctx` from `parameters` (what the server actually runs with), then the largest
/// `<arch>.context_length` in `model_info` (what the model was trained for). Returns None when neither is valid.
pub fn parse_show(body: &[u8]) -> Option<u64> {
    if body.len() as u64 > MAX_SHOW_BYTES {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    if let Some(params) = v.get("parameters").and_then(Value::as_str) {
        for line in params.lines().take(256) {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("num_ctx") {
                if let Some(n) = parts.next().and_then(|s| s.parse::<u64>().ok()).and_then(in_range) {
                    return Some(n);
                }
            }
        }
    }
    let info = v.get("model_info")?.as_object()?;
    info.iter()
        .take(512)
        .filter_map(|(k, val)| {
            let arch = k.strip_suffix(".context_length")?;
            if !arch_ok(arch) {
                return None;
            }
            in_range(val.as_u64()?)
        })
        .max()
}

/// HX-13 fit prediction from NEXUS Runtime `GET /v1/nexus/fit` (nexus-engine cfc4d35e, `NEXUS_FIT_ROUTE=1`).
/// A prediction, not a measurement: Need = resident x1.10 + KV at ctx + 256 MiB vs RAM available now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fit {
    /// "fits", "tight" or "wont-fit".
    pub verdict: String,
    pub ram_needed_bytes: u64,
    pub ram_available_bytes: u64,
    pub ctx: u64,
    /// "gguf-header" or "file-size" (how the size was found).
    pub basis: String,
}

/// Parses the fit answer. None for any other shape (untrusted; allow-listed words and plain numbers only).
pub fn parse_fit(v: &Value) -> Option<Fit> {
    let f = v.get("fit")?;
    let verdict = f.get("verdict")?.as_str()?;
    if !matches!(verdict, "fits" | "tight" | "wont-fit") {
        return None;
    }
    #[allow(clippy::manual_unwrap_or)]
    let basis = match v.get("basis").and_then(Value::as_str) {
        Some(b @ ("gguf-header" | "file-size")) => b,
        _ => "unknown",
    };
    // SECURITY: numbers only, bounded (1 EiB) so a hostile answer cannot overflow display math (CWE-190).
    let n = |k: &str| f.get(k).and_then(Value::as_u64).filter(|x| *x < 1 << 60);
    Some(Fit {
        verdict: verdict.to_string(),
        ram_needed_bytes: n("ram_needed_bytes")?,
        ram_available_bytes: n("ram_available_bytes")?,
        ctx: n("ctx").filter(|c| (1..=MAX_FIT_CTX).contains(c))?,
        basis: basis.to_string(),
    })
}

/// Largest ctx the NEXUS fit route accepts.
pub const MAX_FIT_CTX: u64 = 1_048_576;

/// Rough token estimate for a conversation: about 4 characters per token plus 4 tokens per message for the chat
/// template. Labelled "about" in the UI; never used to cut anything. Saturating so huge inputs cannot overflow.
pub fn estimate<'a>(texts: impl IntoIterator<Item = &'a str>) -> u64 {
    texts.into_iter().fold(0u64, |acc, t| acc.saturating_add((t.chars().count() as u64).div_ceil(4)).saturating_add(4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_num_ctx_then_largest_context_length() {
        let v =
            json!({"parameters": "stop \"<|im_end|>\"\nnum_ctx 8192", "model_info": {"qwen2.context_length": 32768}});
        assert_eq!(parse_show(v.to_string().as_bytes()), Some(8192));
        let v = json!({"model_info": {"llama.context_length": 131072, "clip.context_length": 77, "general.name": "x"}});
        assert_eq!(parse_show(v.to_string().as_bytes()), Some(131072));
    }

    #[test]
    fn refuses_bad_keys_values_and_sizes() {
        let v = json!({"model_info": {"Bad Arch.context_length": 4096, "x.context_length": -1,
            "y.context_length": "4096", "z.context_length": 0, "w.context_length": (MAX_WINDOW + 1)}});
        assert_eq!(parse_show(v.to_string().as_bytes()), None);
        let v = json!({"parameters": "num_ctx 99999999999"});
        assert_eq!(parse_show(v.to_string().as_bytes()), None);
        assert_eq!(parse_show(b"not json"), None);
        let big = vec![b' '; (MAX_SHOW_BYTES + 1) as usize];
        assert_eq!(parse_show(&big), None);
    }

    #[test]
    fn fit_answer_is_allow_listed() {
        let v = json!({"model": "qwen", "source": "gguf", "basis": "gguf-header", "facts": null,
            "fit": {"verdict": "tight", "ram_needed_bytes": 900, "ram_available_bytes": 1000, "resident_bytes": 500,
            "kv_bytes_at_ctx": 100, "ctx": 4096}});
        let f = parse_fit(&v).unwrap();
        assert_eq!((f.verdict.as_str(), f.ctx, f.basis.as_str()), ("tight", 4096, "gguf-header"));
        let mut bad = v.clone();
        bad["fit"]["verdict"] = json!("<b>fits</b>");
        assert!(parse_fit(&bad).is_none());
        let mut bad = v.clone();
        bad["fit"]["ctx"] = json!(0);
        assert!(parse_fit(&bad).is_none());
        let mut odd = v.clone();
        odd["basis"] = json!("rm -rf");
        assert_eq!(parse_fit(&odd).unwrap().basis, "unknown");
    }

    #[test]
    fn estimate_is_about_four_chars_per_token() {
        assert_eq!(estimate(["abcd", "abcde"]), 1 + 4 + 2 + 4);
        assert_eq!(estimate(std::iter::empty()), 0);
    }
}
