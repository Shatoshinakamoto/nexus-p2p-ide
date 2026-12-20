# Advisory database (supply-chain CVE gate)

## What it is & where it lives
A JSON file of security advisories that `core::supply_chain_gate::scan_dependencies_against_db` matches
declared dependencies against. It is **operator-supplied data**, not shipped with the app: the operator
exports it from a vetted source (RustSec Advisory DB, GitHub Advisory Database / GHSA, or the NVD) and
points the IDE at it, pinning its SHA-256 digest. It is read by `AdvisoryDb::from_json_verified(bytes,
expected_sha256_hex)`, which rejects the file if the digest does not match (NIST SI-7).

Recommended location: alongside the IDE's other app data (see [app-data.md](app-data.md)), e.g.
`<app-data>/security/advisory-db.json`, with the expected digest stored in the operator's settings.

## Format
```json
{
  "advisories": [
    {
      "id": "RUSTSEC-2026-0001",
      "ecosystem": "cargo",
      "package": "example-crate",
      "vulnerable_ranges": [">=1.0.0, <1.4.2"],
      "severity": "high",
      "cwe": "CWE-400",
      "summary": "denial of service in the parser on crafted input"
    },
    {
      "id": "GHSA-xxxx-yyyy-zzzz",
      "ecosystem": "npm",
      "package": "example-pkg",
      "vulnerable_ranges": [],
      "severity": "medium",
      "cwe": "",
      "summary": "all published versions affected"
    }
  ]
}
```

### Field rules
| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | string | yes | The advisory id from its source (RUSTSEC-…, GHSA-…, CVE-…). Reported verbatim; never invented. |
| `ecosystem` | `"cargo"` \| `"npm"` | yes | Only matches dependencies of the same ecosystem. |
| `package` | string | yes | Crate / package name (matched case-insensitively). |
| `vulnerable_ranges` | string[] | no (default `[]`) | Each entry = comma-separated comparators AND-ed (`">=1.0.0, <1.4.2"`). Entries are OR-ed. **Empty list ⇒ every version affected.** |
| `severity` | `"high"` \| `"medium"` | yes | Drives whether the Accept dialog blocks (High) or warns (Medium). |
| `cwe` | string | no | Shown in the finding; defaults to `CWE-1035` if empty. |
| `summary` | string | no | One-line description; control characters are stripped and it is length-capped before display (CWE-117). |

Comparators understood: `<`, `<=`, `>`, `>=`, `=` (a bare `1.2.3` is treated as `=1.2.3`) over
`major.minor.patch`. Caret/tilde ranges are **not** expanded — express ranges with explicit comparators.

## Adding, changing, removing entries
- **Who/why/when:** every advisory must come from a named upstream source; record the source and the
  export date in your operator change log. Do not hand-author advisory ranges beyond what the source
  states — a too-broad range causes false blocks, a too-narrow one misses the CVE.
- **After any edit, re-pin the digest:** `sha256sum advisory-db.json` and store the new 64-hex value as
  the expected digest. The gate rejects the file until the pinned digest matches again (this is the
  tamper-evidence, not an obstacle to work around).
- **Approval:** changes to the advisory DB are a security control; route them to whoever owns the IDE's
  security configuration, the same as a firewall allowlist.

## Security risks of misconfiguration
- A **stale** DB silently stops catching new CVEs — refresh on a schedule.
- An **over-broad** `vulnerable_ranges` (or an accidental empty list) blocks safe versions.
- Using `from_json_unverified` (no digest check) lets a forged DB **suppress** a real advisory (CWE-345);
  only do so when the file's provenance is guaranteed by other means (e.g. a signed release artifact).
