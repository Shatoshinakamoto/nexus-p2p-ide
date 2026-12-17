//! ext_detail -- native detail record for one public extension from Open VSX (roadmap HX-5, 2026-12-08).
//!
//! Purpose: the Extensions view today lists names and descriptions. This module reads the registry's detail answer
//! for one extension (`GET https://open-vsx.org/api/{namespace}/{name}`) and turns it into a small, capped, text-only
//! record the view can show before the person installs: licence, categories, rating, download count, publisher and
//! verified flag, repository and homepage links, dependencies and pack members, and the URLs of the readme and
//! changelog. Nothing is installed or run here.
//!
//! OPT-IN / ADDITIVE: a separate file; `extensions.rs` is unchanged. Registry choice: Open VSX only (ADR-029 D1). The
//! Visual Studio Marketplace terms limit its use to Microsoft's own products, so this crate never calls it.
//!
//! Inputs: namespace and name (webview, untrusted), the registry's JSON (network, untrusted).
//! Outputs: [`Detail`] (plain text and numbers) or a fixed [`ExtError`].
//! Security controls:
//!   * Names pass `extensions::name_ok` before they reach the URL (CWE-918, CWE-20); the fetch goes through the
//!     caller's `Get`, which already allows only the registry hosts over https and caps the size (CWE-400).
//!   * Every string is capped and stripped of control, bidi and zero-width characters, lists are capped (CWE-117,
//!     CWE-79 defence in depth, Trojan Source).
//!   * Links are kept only if they are `https://` with no credentials; anything else becomes empty, and the view must
//!     open links in the system browser on the person's click (CWE-601, CWE-79).
//!   * The licence is shown as the extension declares it and is not interpreted (no legal claim).
//!
//! Dependencies: serde / serde_json (already in the crate).

use crate::extensions::{name_ok, ExtError, Get, OPEN_VSX};
use serde::Serialize;
use serde_json::Value;

const MAX_DETAIL: u64 = 1 << 20;
const MAX_LIST: usize = 32;

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Detail {
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub publisher: String,
    /// True when Open VSX marks the namespace as verified. Informational, not a security guarantee.
    pub verified: bool,
    pub license: String,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub downloads: u64,
    /// 0.0 to 5.0, or -1.0 when there are no reviews.
    pub rating: f64,
    pub review_count: u64,
    pub repository: String,
    pub homepage: String,
    pub readme_url: String,
    pub changelog_url: String,
    pub dependencies: Vec<String>,
    pub bundled: Vec<String>,
    /// Engine range the extension asks for, e.g. `^1.80.0`.
    pub engine: String,
    /// True when it asks for proposed VS Code APIs, which the IDE refuses to run.
    pub proposed_api: bool,
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !('\u{202a}'..='\u{202e}').contains(c)
                && !('\u{2066}'..='\u{2069}').contains(c)
                && *c != '\u{200b}'
        })
        .take(max)
        .collect()
}

fn s(v: &Value, key: &str, max: usize) -> String {
    clean(v.get(key).and_then(Value::as_str).unwrap_or(""), max)
}

/// Keeps a link only when it is plain `https://host/...` without credentials, spaces or quotes.
pub fn safe_link(u: &str) -> String {
    let ok = u.len() <= 2048
        && u.starts_with("https://")
        && !u[8..].split('/').next().unwrap_or("").contains('@')
        && !u.chars().any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '<' || c == '>' || c == '\\')
        && u[8..].split('/').next().map(|h| h.len() > 3 && h.contains('.')).unwrap_or(false);
    if ok {
        u.to_string()
    } else {
        String::new()
    }
}

fn list(v: &Value, key: &str, max: usize) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter().filter_map(Value::as_str).map(|x| clean(x, max)).filter(|x| !x.is_empty()).take(MAX_LIST).collect()
        })
        .unwrap_or_default()
}

fn ext_ref_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let ns = e.get("namespace").and_then(Value::as_str)?;
                    let n = e.get("extension").and_then(Value::as_str)?;
                    (name_ok(ns) && name_ok(n)).then(|| format!("{ns}.{n}"))
                })
                .take(MAX_LIST)
                .collect()
        })
        .unwrap_or_default()
}

/// Parses the registry's detail JSON. Pure, so it is tested without a network.
pub fn parse(v: &Value) -> Detail {
    let files = v.get("files").cloned().unwrap_or(Value::Null);
    let link = |k: &str| safe_link(files.get(k).and_then(Value::as_str).unwrap_or(""));
    let rating = v.get("averageRating").and_then(Value::as_f64).filter(|r| (0.0..=5.0).contains(r)).unwrap_or(-1.0);
    Detail {
        namespace: s(v, "namespace", 100),
        name: s(v, "name", 100),
        version: s(v, "version", 64),
        display_name: s(v, "displayName", 200),
        description: s(v, "description", 1000),
        publisher: v.get("publishedBy").map(|p| s(p, "loginName", 100)).unwrap_or_default(),
        verified: v.get("verified").and_then(Value::as_bool).unwrap_or(false),
        license: s(v, "license", 100),
        categories: list(v, "categories", 50),
        tags: list(v, "tags", 50),
        downloads: v.get("downloadCount").and_then(Value::as_u64).unwrap_or(0),
        rating,
        review_count: v.get("reviewCount").and_then(Value::as_u64).unwrap_or(0),
        repository: safe_link(v.get("repository").and_then(Value::as_str).unwrap_or("")),
        homepage: safe_link(v.get("homepage").and_then(Value::as_str).unwrap_or("")),
        readme_url: link("readme"),
        changelog_url: link("changelog"),
        dependencies: ext_ref_list(v, "dependencies"),
        bundled: ext_ref_list(v, "bundledExtensions"),
        engine: v.get("engines").map(|e| s(e, "vscode", 64)).unwrap_or_default(),
        proposed_api: v.get("enabledApiProposals").and_then(Value::as_array).map(|a| !a.is_empty()).unwrap_or(false),
    }
}

/// Fetches and parses the detail of `namespace.name` (latest version) from Open VSX.
pub fn fetch(get: Get, namespace: &str, name: &str) -> Result<Detail, ExtError> {
    if !name_ok(namespace) || !name_ok(name) {
        return Err(ExtError::BadInput);
    }
    let body = get(&format!("{OPEN_VSX}/api/{namespace}/{name}"), MAX_DETAIL)?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| ExtError::BadPackage)?;
    if v.get("error").is_some() || !v.is_object() {
        return Err(ExtError::BadPackage);
    }
    Ok(parse(&v))
}

/// Open VSX categories the browse filter allows (the registry's own list, as VS Code names them). Allow-list, so a
/// category can never add other query parameters (CWE-20, CWE-74).
pub const CATEGORIES: [&str; 18] = [
    "Programming Languages",
    "Snippets",
    "Linters",
    "Themes",
    "Debuggers",
    "Formatters",
    "Keymaps",
    "SCM Providers",
    "Other",
    "Extension Packs",
    "Language Packs",
    "Data Science",
    "Machine Learning",
    "Visualization",
    "Notebooks",
    "Education",
    "Testing",
    "AI",
];
/// Sort orders the registry accepts.
pub const SORTS: [&str; 4] = ["relevance", "downloadCount", "averageRating", "timestamp"];

/// Browses Open VSX (roadmap HX-7): optional text, optional category from [`CATEGORIES`], a sort from [`SORTS`],
/// and a page offset (multiple of `extensions::PAGE`, at most 10,000). Text may be empty when a category is chosen.
pub fn browse(
    get: Get,
    query: &str,
    category: &str,
    sort: &str,
    offset: usize,
) -> Result<Vec<crate::extensions::Summary>, ExtError> {
    use crate::extensions::{query_escape, search_url, PAGE};
    let q = query.trim();
    let bad_q = q.chars().count() > 100 || q.chars().any(char::is_control);
    let cat_ok = category.is_empty() || CATEGORIES.contains(&category);
    if bad_q
        || !cat_ok
        || !SORTS.contains(&sort)
        || offset > 10_000
        || !offset.is_multiple_of(PAGE)
        || (q.is_empty() && category.is_empty())
    {
        return Err(ExtError::BadInput);
    }
    let mut url = format!("{OPEN_VSX}/api/-/search?size={PAGE}&offset={offset}&sortBy={sort}&sortOrder=desc");
    if !q.is_empty() {
        url.push_str(&format!("&query={}", query_escape(q)));
    }
    if !category.is_empty() {
        url.push_str(&format!("&category={}", query_escape(category)));
    }
    search_url(get, &url)
}

/// Offline suggestions for an open folder (roadmap HX-7): from the file extensions seen in the folder's top levels,
/// the search words worth trying. Nothing is sent anywhere until the person clicks one.
pub fn recommend(exts: &[&str]) -> Vec<&'static str> {
    const MAP: [(&str, &str); 22] = [
        ("rs", "rust"),
        ("go", "go"),
        ("py", "python"),
        ("ts", "typescript"),
        ("tsx", "react"),
        ("js", "javascript"),
        ("java", "java"),
        ("kt", "kotlin"),
        ("cs", "csharp"),
        ("cpp", "c++"),
        ("c", "c/c++"),
        ("rb", "ruby"),
        ("php", "php"),
        ("swift", "swift"),
        ("lua", "lua"),
        ("toml", "toml"),
        ("yaml", "yaml"),
        ("yml", "yaml"),
        ("md", "markdown"),
        ("dockerfile", "docker"),
        ("tf", "terraform"),
        ("sh", "shellcheck"),
    ];
    let mut out: Vec<&'static str> = vec![];
    for e in exts {
        let e = e.trim_start_matches('.').to_ascii_lowercase();
        if let Some((_, q)) = MAP.iter().find(|(k, _)| *k == e) {
            if !out.contains(q) {
                out.push(q);
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_and_cleans() {
        let v = json!({
            "namespace": "dracula-theme", "name": "theme-dracula", "version": "2.25.1",
            "displayName": "Dracula\u{202e} Official", "description": "Dark\u{1b}[31m theme",
            "verified": true, "license": "MIT", "downloadCount": 12345, "averageRating": 4.5, "reviewCount": 10,
            "categories": ["Themes"], "repository": "https://github.com/dracula/visual-studio-code",
            "homepage": "javascript:alert(1)",
            "files": {"readme": "https://openvsx.eclipsecontent.org/x/README.md", "changelog": "http://evil/x"},
            "dependencies": [{"namespace": "a", "extension": "b"}, {"namespace": "../x", "extension": "y"}],
            "engines": {"vscode": "^1.80.0"}, "enabledApiProposals": ["foo"],
            "publishedBy": {"loginName": "dracula"}
        });
        let d = parse(&v);
        assert_eq!(d.display_name, "Dracula Official");
        assert_eq!(d.description, "Dark[31m theme");
        assert_eq!(d.homepage, "");
        assert_eq!(d.changelog_url, "");
        assert!(d.readme_url.starts_with("https://"));
        assert_eq!(d.dependencies, vec!["a.b"]);
        assert!(d.proposed_api && d.verified);
        assert_eq!(d.rating, 4.5);
    }

    #[test]
    fn links_are_strict() {
        for bad in [
            "http://a.b/",
            "https://u:p@a.b/",
            "https://a.b/ x",
            "https://a/",
            "//a.b",
            "ftp://a.b",
            "https://a.b/\"",
            "https://localhost/",
        ] {
            assert_eq!(safe_link(bad), "", "{bad}");
        }
        assert_eq!(safe_link("https://github.com/a/b"), "https://github.com/a/b");
    }

    #[test]
    fn fetch_checks_names_and_errors() {
        let get = |_: &str, _: u64| -> Result<Vec<u8>, ExtError> { Ok(br#"{"error":"nope"}"#.to_vec()) };
        assert_eq!(fetch(&get, "../x", "y").err(), Some(ExtError::BadInput));
        assert_eq!(fetch(&get, "a", "b").err(), Some(ExtError::BadPackage));
        let ok = |u: &str, _: u64| -> Result<Vec<u8>, ExtError> {
            assert_eq!(u, "https://open-vsx.org/api/a/b");
            Ok(br#"{"namespace":"a","name":"b","version":"1.0.0","averageRating":9}"#.to_vec())
        };
        let d = fetch(&ok, "a", "b").unwrap();
        assert_eq!(d.rating, -1.0);
    }

    #[test]
    fn browse_builds_safe_urls() {
        let seen = std::sync::Mutex::new(String::new());
        let get = |u: &str, _: u64| -> Result<Vec<u8>, ExtError> {
            *seen.lock().unwrap() = u.to_string();
            Ok(br#"{"extensions":[{"namespace":"a","name":"b","version":"1.0.0"}]}"#.to_vec())
        };
        let r = browse(&get, "dark theme&x=1", "Themes", "downloadCount", 20).unwrap();
        assert_eq!(r.len(), 1);
        let u = seen.lock().unwrap().clone();
        assert!(u.starts_with("https://open-vsx.org/api/-/search?size=20&offset=20&sortBy=downloadCount"), "{u}");
        assert!(u.contains("query=dark%20theme%26x%3D1") && u.contains("category=Themes"), "{u}");
        browse(&get, "", "Programming Languages", "relevance", 0).unwrap();
        assert!(seen.lock().unwrap().ends_with("category=Programming%20Languages"));
        for (q, c, s, o) in [
            ("", "", "relevance", 0),
            ("x", "Evil&a=1", "relevance", 0),
            ("x", "", "name; drop", 0),
            ("x", "", "relevance", 7),
            ("x", "", "relevance", 20_000),
            ("a\u{7}", "", "relevance", 0),
        ] {
            assert_eq!(browse(&get, q, c, s, o).err(), Some(ExtError::BadInput), "{q} {c} {s} {o}");
        }
    }

    #[test]
    fn recommend_is_offline_and_capped() {
        assert_eq!(recommend(&["rs", ".PY", "rs", "unknown"]), vec!["rust", "python"]);
        let many = ["rs", "go", "py", "ts", "tsx", "js", "java", "kt", "cs", "cpp"];
        assert_eq!(recommend(&many).len(), 8);
    }
}
