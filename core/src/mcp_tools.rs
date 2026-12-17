//! mcp_tools.rs -- read-only MCP-NX tool listing from the local NEXUS Proxy (HX-17).
//!
//! Purpose: the hybrid IDE + ADE shows which MCP tools the local NEXUS Proxy's MCP-NX layer knows (server, name,
//! one-line purpose, side-effect class, parameter names), as the first step toward using MCP-NX as an optional agent
//! tool source. This step only LISTS tools; nothing here runs one. Plan: docs/roadmap/HYBRID-IDE-ADE-PLAN.md (HX-17);
//! feature page docs/features/mcp-nx-tools.md.
//!
//! Input: one `GET /v1/nexus/mcp/tools` answer from NEXUS Proxy on `127.0.0.1` (nexus-engine e79c9bb3). The route is
//! off unless the proxy runs with `NEXUS_MCP_NX=1` (404 `mcp_nx_off`) and is a management read: with
//! `NEXUS_MANAGEMENT_TOKEN` set it answers 401, because the IDE never holds that token.
//! Output: a [`ToolsView`] (`Shown` / `Off` / `NeedsDesktop` / `Unavailable`) with allow-listed, capped fields.
//!
//! Security:
//!   - READ-ONLY: GET only; no tool is executed and no tool call is built from this list (OWASP LLM06, NIST AC-6).
//!   - Loopback only: the URL is checked by `nexus::is_engine_url` before any I/O; the probe agent follows no
//!     redirects and ignores env proxies (CWE-918, CWE-601, NIST SC-7).
//!   - Bounded: body at most [`MAX_BODY`], at most [`MAX_TOOLS`] tools and [`MAX_PARAMS`] parameter names each,
//!     every string cleaned of control characters and capped (CWE-400, CWE-117).
//!   - Allow-listed: `class` must be readonly|write|destructive, server/tool/parameter names must match a name
//!     charset; anything else drops the entry. The full input schema is NOT kept, only top-level parameter names,
//!     so schema text written by a tool author never reaches the model or the screen as markup (CWE-20, CWE-79).
//!   - No API key or management token is sent or stored (CWE-522).
//!
//! Dependencies: `ureq` and `serde_json`, already used by `nexus.rs` (no new crates).
use std::io::Read;

use serde::Serialize;
use serde_json::Value;

use crate::nexus;

/// Biggest listing read (the route can return up to 8,192 tools with schemas; CWE-400).
pub const MAX_BODY: u64 = 2 << 20;
/// Most tools kept for display.
pub const MAX_TOOLS: usize = 500;
/// Most parameter names kept per tool.
pub const MAX_PARAMS: usize = 16;
/// Longest one-line purpose kept.
const MAX_DESC: usize = 200;
/// Longest server, tool or parameter name kept.
const MAX_NAME: usize = 64;

/// One listed tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct McpTool {
    /// The registry id (`server:tool`), which `/nexus/tools/execute` needs for live MCP tools.
    pub id: String,
    pub server: String,
    pub name: String,
    /// One-line purpose, cleaned text.
    pub description: String,
    /// "readonly", "write" or "destructive".
    pub class: String,
    /// Top-level parameter names from the input schema (names only).
    pub params: Vec<String>,
}

/// What the IDE can show about the proxy's MCP-NX tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolsView {
    /// The listing, with the proxy's own count and whether either side cut it.
    Shown { tools: Vec<McpTool>, total: u64, truncated: bool },
    /// The proxy runs without `NEXUS_MCP_NX=1`.
    Off,
    /// The proxy has a management token; the person opens NEXUS Desktop instead.
    NeedsDesktop,
    /// Not running, an older proxy without the route, or an answer we could not read.
    Unavailable,
}

/// Keeps printable characters only (no control characters), capped at `max` characters.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// A server, tool or parameter name: 1..=64 of `[A-Za-z0-9_.:-]`.
fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// A registry id: 1..=129 of the name charset (`server:tool`).
fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2 * MAX_NAME + 1 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// Parses one tool entry; None drops it (bad name, unknown class).
fn parse_tool(v: &Value) -> Option<McpTool> {
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let id = s("id").filter(|x| id_ok(x))?;
    let server = s("server").filter(|x| name_ok(x))?;
    let name = s("name").filter(|x| name_ok(x))?;
    let class = s("class").filter(|c| matches!(*c, "readonly" | "write" | "destructive"))?;
    let params = v
        .get("input_schema")
        .and_then(|x| x.get("properties"))
        .and_then(Value::as_object)
        .map(|m| m.keys().filter(|k| name_ok(k)).take(MAX_PARAMS).cloned().collect())
        .unwrap_or_default();
    Some(McpTool {
        id: id.to_string(),
        server: server.to_string(),
        name: name.to_string(),
        description: clean(s("description").unwrap_or(""), MAX_DESC),
        class: class.to_string(),
        params,
    })
}

/// Maps the route's status and body to a view.
pub fn parse_listing(status: u16, body: Option<&Value>) -> ToolsView {
    match status {
        200..=299 => {}
        401 | 403 => return ToolsView::NeedsDesktop,
        404 if body.and_then(|b| b.get("code")).and_then(Value::as_str) == Some("mcp_nx_off") => return ToolsView::Off,
        _ => return ToolsView::Unavailable,
    }
    let Some(b) = body else { return ToolsView::Unavailable };
    // The route always says read_only: true; anything else is not the answer we expect.
    if b.get("read_only").and_then(Value::as_bool) != Some(true) {
        return ToolsView::Unavailable;
    }
    let Some(list) = b.get("tools").and_then(Value::as_array) else { return ToolsView::Unavailable };
    let tools: Vec<McpTool> = list.iter().filter_map(parse_tool).take(MAX_TOOLS).collect();
    let total = b.get("count").and_then(Value::as_u64).unwrap_or(list.len() as u64).min(1 << 20);
    let truncated = b.get("truncated").and_then(Value::as_bool).unwrap_or(false) || list.len() > MAX_TOOLS;
    ToolsView::Shown { tools, total, truncated }
}

/// Reads the listing from the proxy at `proxy_url` (must be a loopback NEXUS URL), optionally one class only.
///
/// Security: refuses non-loopback URLs before any I/O (CWE-918); the class is one of three constants, so nothing
/// from outside is put into the query (CWE-74); GET only (AC-6).
pub fn read_from(proxy_url: &str, class: Option<&str>) -> ToolsView {
    if !nexus::is_engine_url(proxy_url) {
        return ToolsView::Unavailable;
    }
    let q = match class {
        None => "",
        Some("readonly") => "?class=readonly",
        Some("write") => "?class=write",
        Some("destructive") => "?class=destructive",
        Some(_) => return ToolsView::Unavailable,
    };
    let agent = nexus::probe_agent();
    let Ok(resp) = agent.get(&format!("{proxy_url}/v1/nexus/mcp/tools{q}")).call() else {
        return ToolsView::Unavailable;
    };
    let status = resp.status().as_u16();
    let mut bytes = Vec::new();
    // SECURITY: read at most MAX_BODY + 1 bytes and drop an oversized answer (CWE-400).
    let _ = resp.into_body().into_reader().take(MAX_BODY + 1).read_to_end(&mut bytes);
    let body: Option<Value> = if bytes.len() as u64 > MAX_BODY { None } else { serde_json::from_slice(&bytes).ok() };
    parse_listing(status, body.as_ref())
}

/// Reads the listing from the discovered local NEXUS Proxy.
pub fn read(class: Option<&str>) -> ToolsView {
    read_from(&nexus::discover_endpoints().proxy_url, class)
}

// ---- HX-17 part 2: read-only NEXUS tools as an optional agent tool source ----------------------------------------
//
// Security (in addition to the header):
//   - Only `readonly` tools are ever offered to the model; write and destructive tools are never in the definitions,
//     and a call whose name is not in this turn's map is refused before any I/O (OWASP LLM06, NIST AC-6).
//   - Every call is approved by the person first (the shell asks, see app/src-tauri/src/agent.rs); this module never
//     calls `execute` on its own.
//   - The request carries only `tool_name`, `args` and a fixed `session_id`: never `approved`, `allow_write`,
//     `allow_destructive`, `mock_output` or `approval_id`, so the IDE cannot claim a grant (CWE-639, CWE-285). NEXUS
//     still applies its own registry allow-list, trusted side-effect level and guardrail.
//   - Arguments at most [`MAX_ARGS`] bytes; answers at most [`MAX_EXEC_BODY`]; text for the model capped at
//     [`MAX_RESULT`] (CWE-400). The proxy's text is data for the model, shown to the person as a tool line only.

/// Most NEXUS tools offered to the model in one turn (keeps the prompt small).
pub const MAX_AGENT_TOOLS: usize = 24;
/// Largest argument object sent to NEXUS.
pub const MAX_ARGS: usize = 64 << 10;
/// Largest execute answer read.
pub const MAX_EXEC_BODY: u64 = 1 << 20;
/// Longest result text handed to the model.
pub const MAX_RESULT: usize = 16 << 10;
/// Fixed session id the IDE uses for its calls (NEXUS budgets and audit are per session).
pub const SESSION_ID: &str = "p2p-ide-agent";
/// Prefix of every NEXUS tool's function name, so they never collide with the IDE's own tools.
pub const FN_PREFIX: &str = "nexus__";

/// The function name the model sees for a tool: `nexus__<server>__<tool>` with `.`, `:` and `-` mapped to `_`,
/// at most 64 characters (the OpenAI function-name limit). None when it would be too long.
pub fn fn_name(t: &McpTool) -> Option<String> {
    let m =
        |x: &str| x.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect::<String>();
    let n = format!("{FN_PREFIX}{}__{}", m(&t.server), m(&t.name));
    (n.len() <= 64).then_some(n)
}

/// Builds the agent tool definitions for the READ-ONLY tools in `view` and the map from function name to registry
/// id. Write and destructive tools are skipped; names that would collide are skipped (first one wins).
pub fn agent_defs(view: &ToolsView) -> (Vec<Value>, Vec<(String, String)>) {
    let ToolsView::Shown { tools, .. } = view else { return (vec![], vec![]) };
    let mut defs = Vec::new();
    let mut map: Vec<(String, String)> = Vec::new();
    for t in tools.iter().filter(|t| t.class == "readonly") {
        if map.len() >= MAX_AGENT_TOOLS {
            break;
        }
        let Some(name) = fn_name(t) else { continue };
        if map.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let props: serde_json::Map<String, Value> =
            t.params.iter().map(|p| (p.clone(), serde_json::json!({}))).collect();
        let desc = format!("NEXUS tool {} (reads only). {}", t.id, t.description);
        defs.push(serde_json::json!({"type": "function", "function": {
            "name": name, "description": desc, "parameters": {"type": "object", "properties": props}}}));
        map.push((name, t.id.clone()));
    }
    (defs, map)
}

/// Turns an execute answer into the text the model gets, and whether it succeeded.
pub fn result_text(status: u16, body: Option<&Value>) -> (String, bool) {
    let cap = |s: String| -> String {
        if s.len() <= MAX_RESULT {
            return s;
        }
        let mut end = MAX_RESULT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}... (cut)", &s[..end])
    };
    match status {
        200..=299 => {}
        401 | 403 => return ("error: NEXUS refused this tool call (policy, budget or management token)".into(), false),
        404 => return ("error: NEXUS does not know this tool".into(), false),
        _ => return (format!("error: NEXUS answered HTTP {status}"), false),
    }
    let Some(b) = body else { return ("error: NEXUS sent an answer the IDE could not read".into(), false) };
    let ok = b.get("success").and_then(Value::as_bool).unwrap_or(false);
    if b.get("error").and_then(Value::as_str) == Some("approval_required") {
        return (
            "error: NEXUS holds this call for the owner's approval in NEXUS Desktop; it did not run".into(),
            false,
        );
    }
    let summary = b.get("summary").and_then(Value::as_str).unwrap_or("");
    let facts = b.get("extracted_facts").filter(|f| f.as_array().is_some_and(|a| !a.is_empty()));
    let mut text = if ok {
        summary.to_string()
    } else {
        format!("error: {}", b.get("error").and_then(Value::as_str).unwrap_or(summary))
    };
    if let Some(f) = facts {
        text.push_str("\nfacts: ");
        text.push_str(&f.to_string());
    }
    (cap(text), ok)
}

/// Runs ONE read-only NEXUS tool through `POST {proxy}/nexus/tools/execute`. `id` must come from this turn's map
/// (the caller looks it up); `args` is the model's argument text.
///
/// Security: loopback URL checked before I/O (CWE-918); id re-checked against the charset; args must be a JSON
/// object of at most [`MAX_ARGS`] bytes (CWE-20, CWE-400); only fixed fields are sent (see the section comment).
pub fn execute_on(proxy_url: &str, id: &str, args: &str) -> (String, bool) {
    if !nexus::is_engine_url(proxy_url) || !id_ok(id) {
        return ("error: NEXUS Proxy is not available".into(), false);
    }
    if args.len() > MAX_ARGS {
        return ("error: the arguments are too large".into(), false);
    }
    let args: Value = match serde_json::from_str(if args.trim().is_empty() { "{}" } else { args }) {
        Ok(v @ Value::Object(_)) => v,
        _ => return ("error: the arguments must be a JSON object".into(), false),
    };
    // SECURITY: only these three fields; never a grant, approval id or mock field.
    let body = serde_json::json!({"tool_name": id, "args": args, "session_id": SESSION_ID}).to_string();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .timeout_connect(Some(std::time::Duration::from_secs(2)))
        // SECURITY: never follow redirects or use an env proxy for loopback traffic (CWE-601, CWE-918).
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .into();
    let Ok(resp) = agent
        .post(format!("{proxy_url}/nexus/tools/execute"))
        .header("Content-Type", "application/json")
        .send(body.as_bytes())
    else {
        return ("error: NEXUS Proxy did not answer".into(), false);
    };
    let status = resp.status().as_u16();
    let mut bytes = Vec::new();
    let _ = resp.into_body().into_reader().take(MAX_EXEC_BODY + 1).read_to_end(&mut bytes);
    let v: Option<Value> = if bytes.len() as u64 > MAX_EXEC_BODY { None } else { serde_json::from_slice(&bytes).ok() };
    result_text(status, v.as_ref())
}

/// The discovered local NEXUS Proxy URL.
pub fn proxy_url() -> String {
    nexus::discover_endpoints().proxy_url
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn listing_keeps_allow_listed_fields_only_hx17() {
        let v = json!({"count": 4, "truncated": false, "read_only": true, "tools": [
            {"id": "t1", "server": "fs", "name": "read_file", "description": "Read a file\u{1b}[2J <b>now</b>",
             "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "bad key": {}}},
             "class": "readonly", "read_only": true, "embedding": [0.1]},
            {"id": "t2", "server": "fs", "name": "rm_rf", "class": "destructive", "input_schema": {}},
            {"id": "t3", "server": "x y", "name": "n", "class": "readonly"},
            {"id": "t4", "server": "git", "name": "push", "class": "admin"}
        ]});
        let ToolsView::Shown { tools, total, truncated } = parse_listing(200, Some(&v)) else { panic!("not shown") };
        assert_eq!((total, truncated, tools.len()), (4, false, 2));
        assert_eq!(tools[0].description, "Read a file[2J <b>now</b>");
        assert_eq!(tools[0].params, vec!["path".to_string()]);
        assert_eq!(tools[1].class, "destructive");
        let text = serde_json::to_string(&tools).unwrap();
        assert!(!text.contains("embedding") && !text.contains("input_schema"));
        assert_eq!(tools[0].id, "t1");
    }

    #[test]
    fn statuses_map_to_views_hx17() {
        assert_eq!(parse_listing(404, Some(&json!({"code": "mcp_nx_off"}))), ToolsView::Off);
        assert_eq!(parse_listing(404, Some(&json!({"code": "other"}))), ToolsView::Unavailable);
        assert_eq!(parse_listing(401, None), ToolsView::NeedsDesktop);
        assert_eq!(parse_listing(403, None), ToolsView::NeedsDesktop);
        assert_eq!(parse_listing(500, None), ToolsView::Unavailable);
        // Not the expected shape: no read_only marker.
        assert_eq!(parse_listing(200, Some(&json!({"tools": []}))), ToolsView::Unavailable);
    }

    #[test]
    fn long_lists_are_cut_and_marked_hx17() {
        let tools: Vec<Value> = (0..MAX_TOOLS + 5)
            .map(|i| json!({"id": format!("s:t{i}"), "server": "s", "name": format!("t{i}"), "class": "write"}))
            .collect();
        let v = json!({"count": tools.len(), "truncated": false, "read_only": true, "tools": tools});
        let ToolsView::Shown { tools, truncated, .. } = parse_listing(200, Some(&v)) else { panic!() };
        assert_eq!(tools.len(), MAX_TOOLS);
        assert!(truncated);
    }

    #[test]
    fn non_loopback_is_refused_before_io_hx17() {
        assert_eq!(read_from("http://10.0.0.5:11435", None), ToolsView::Unavailable);
        assert_eq!(read_from("http://127.0.0.1:11435", Some("x&y=1")), ToolsView::Unavailable);
    }

    #[test]
    fn reads_a_fake_proxy_with_get_only_hx17() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = std::io::Read::read(&mut s, &mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"count":1,"truncated":false,"read_only":true,"tools":[{"id":"fs:list","server":"fs","name":"list","description":"List","class":"readonly","input_schema":{"properties":{"dir":{}}}}]}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            req
        });
        let v = read_from(&format!("http://127.0.0.1:{port}"), Some("readonly"));
        let req = h.join().unwrap();
        assert!(req.starts_with("GET /v1/nexus/mcp/tools?class=readonly "), "{req}");
        assert!(!req.to_ascii_lowercase().contains("authorization"));
        let ToolsView::Shown { tools, .. } = v else { panic!("{v:?}") };
        assert_eq!(tools[0].params, vec!["dir".to_string()]);
    }

    fn tool(id: &str, class: &str) -> McpTool {
        let (server, name) = id.split_once(':').unwrap();
        McpTool {
            id: id.into(),
            server: server.into(),
            name: name.into(),
            description: "d".into(),
            class: class.into(),
            params: vec!["path".into()],
        }
    }

    #[test]
    fn agent_defs_offer_read_only_tools_only_hx17() {
        let view = ToolsView::Shown {
            tools: vec![
                tool("fs:read_file", "readonly"),
                tool("fs:delete_path", "destructive"),
                tool("git:commit", "write"),
                tool("fs.x:read-file", "readonly"),
                tool("fs_x:read_file", "readonly"),
            ],
            total: 5,
            truncated: false,
        };
        let (defs, map) = agent_defs(&view);
        let names: Vec<&str> = map.iter().map(|(n, _)| n.as_str()).collect();
        // fs.x:read-file and fs_x:read_file map to the same function name: the first wins.
        assert_eq!(names, vec!["nexus__fs__read_file", "nexus__fs_x__read_file"]);
        assert_eq!(map[1].1, "fs.x:read-file");
        let text = serde_json::to_string(&defs).unwrap();
        assert!(!text.contains("delete_path") && !text.contains("commit"));
        assert_eq!(defs[0]["function"]["parameters"]["properties"]["path"], serde_json::json!({}));
        assert_eq!(agent_defs(&ToolsView::Off), (vec![], vec![]));
    }

    #[test]
    fn execute_sends_only_fixed_fields_hx17() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // Read headers and the whole body (the client may send them in separate writes).
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = std::io::Read::read(&mut s, &mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&got).to_string();
                if let Some(i) = t.find("\r\n\r\n") {
                    let len: usize = t
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if got.len() >= i + 4 + len || n == 0 {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&got).to_string();
            let body =
                r#"{"tool_call_id":"c","success":true,"summary":"3 files","extracted_facts":[{"n":3}],"error":null}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            req
        });
        let (text, ok) = execute_on(&format!("http://127.0.0.1:{port}"), "fs:list", r#"{"dir":".","approved":true}"#);
        let req = h.join().unwrap();
        assert!(ok && text.starts_with("3 files") && text.contains(r#"{"n":3}"#), "{text}");
        assert!(req.starts_with("POST /nexus/tools/execute "), "{req}");
        let body = &req[req.find("\r\n\r\n").unwrap() + 4..];
        let v: Value = serde_json::from_str(body).unwrap();
        // Top-level fields are fixed; a grant the model put inside args stays inside args (NEXUS ignores it there).
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["args", "session_id", "tool_name"]);
        assert_eq!(v["tool_name"], "fs:list");
    }

    #[test]
    fn execute_refuses_bad_input_before_io_hx17() {
        assert!(!execute_on("http://10.0.0.5:11435", "fs:list", "{}").1);
        assert!(!execute_on("http://127.0.0.1:65530", "fs list", "{}").1);
        assert_eq!(
            execute_on("http://127.0.0.1:65530", "fs:list", "[1]").0,
            "error: the arguments must be a JSON object"
        );
        assert_eq!(
            execute_on("http://127.0.0.1:65530", "fs:list", &"x".repeat(MAX_ARGS + 1)).0,
            "error: the arguments are too large"
        );
    }

    #[test]
    fn results_map_statuses_and_held_calls_hx17() {
        assert!(result_text(403, None).0.contains("refused"));
        let held = serde_json::json!({"success": false, "error": "approval_required", "summary": "Waiting <b>"});
        assert!(result_text(200, Some(&held)).0.contains("did not run"));
        let fail = serde_json::json!({"success": false, "error": "boom", "summary": ""});
        assert_eq!(result_text(200, Some(&fail)), ("error: boom".to_string(), false));
        let big = serde_json::json!({"success": true, "summary": "é".repeat(MAX_RESULT)});
        let (t, ok) = result_text(200, Some(&big));
        assert!(ok && t.ends_with("... (cut)") && t.len() <= MAX_RESULT + 12);
    }

    /// Real execute check (scripts/mcp_tools_e2e.sh): the proxy lists a read-only `virtual:memory.recall` card and a
    /// read-only `fs:read_file` card with no MCP gateway behind it. Set P2PIDE_REAL_MCP_URL and P2PIDE_REAL_MCP_EXEC=1.
    #[test]
    fn real_proxy_execute_hx17() {
        let (Ok(url), Ok(_)) = (std::env::var("P2PIDE_REAL_MCP_URL"), std::env::var("P2PIDE_REAL_MCP_EXEC")) else {
            return;
        };
        let (defs, map) = agent_defs(&read_from(&url, Some("readonly")));
        eprintln!("offered: {:?}", map);
        assert!(!serde_json::to_string(&defs).unwrap().contains("delete_path"));
        let id = &map.iter().find(|(n, _)| n == "nexus__virtual__memory_recall").expect("virtual tool offered").1;
        let (text, ok) = execute_on(&url, id, r#"{"query":"hello"}"#);
        eprintln!("virtual: {ok} {text}");
        assert!(ok && text.contains("memories"), "{text}");
        // A live MCP tool with no gateway configured: NEXUS refuses, the model gets an error line, nothing ran.
        let (text, ok) = execute_on(&url, "fs:read_file", r#"{"path":"README.md"}"#);
        eprintln!("fs: {ok} {text}");
        assert!(!ok && text.starts_with("error: "), "{text}");
    }

    /// Real check against a running nexus-proxy; set P2PIDE_REAL_MCP_URL (e.g. `http://127.0.0.1:11435`) and
    /// P2PIDE_REAL_MCP_EXPECT = shown | off | needs_desktop (scripts/mcp_tools_e2e.sh). Without them it returns early.
    #[test]
    fn real_proxy_listing_hx17() {
        let (Ok(url), Ok(want)) = (std::env::var("P2PIDE_REAL_MCP_URL"), std::env::var("P2PIDE_REAL_MCP_EXPECT"))
        else {
            return;
        };
        let v = read_from(&url, None);
        eprintln!("real listing: {v:?}");
        match want.as_str() {
            "shown" => {
                let ToolsView::Shown { tools, total, .. } = &v else { panic!("{v:?}") };
                assert_eq!(*total, 3);
                assert!(tools.iter().any(|t| t.server == "fs" && t.name == "read_file" && t.params == ["path"]));
                let ToolsView::Shown { tools, .. } = read_from(&url, Some("destructive")) else { panic!() };
                assert!(tools.len() == 1 && tools[0].class == "destructive", "{tools:?}");
            }
            "off" => assert_eq!(v, ToolsView::Off),
            "needs_desktop" => assert_eq!(v, ToolsView::NeedsDesktop),
            other => panic!("unknown expectation {other}"),
        }
    }
}
