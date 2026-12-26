# IDE settings file `p2p-ide-settings/v1`

- **What:** the file written by **Move settings → Export to file** and read by **Import from file**
  ([features/settings-export.md](../features/settings-export.md)). Read by `core/src/settings_io.rs` `parse`.
- **Where:** wherever the person saves it (default name `p2p-ide-settings.json`). The IDE never reads it on its own.
- **Added:** 2026-12-08, HX-16 (owner request: finish the hybrid IDE + ADE roadmap).
- **Format:** JSON, at most 256 KiB, unknown fields refused at every level.

| Key | Type | Required | Rules | Notes |
|---|---|---|---|---|
| `schema` | string | yes | exactly `p2p-ide-settings/v1` | |
| `exported_at` | integer | yes | Unix seconds | informational |
| `gateways` | array | no | at most 32 | |
| `gateways[].name` | string | yes | same rules as a typed name | |
| `gateways[].url` | string | yes | https host[:port] with no path; `http://127.0.0.1:port` only for a dev gateway | |
| `gateways[].kind` | string | yes | `public` or `manual` | `public` keeps public-address-only connections |
| `gateways[].ca_pem` | string | no | PEM certificates only | pinned trust root; not secret |
| `gateways[].engine_policy` | string | no | one of `auto, ollama, nexus, nexus-proxy, nexus-native, nexus-slice, mixed` | I8a |
| `gateways[].route` | string | no | I8a route syntax, no CR/LF | |
| `extensions` | array of strings | no | at most 200; `namespace.name`, lowercase `[a-z0-9_-]`, 1..64 each | listed, never installed |

Example (placeholders):

```json
{
  "schema": "p2p-ide-settings/v1",
  "exported_at": 1765180800,
  "gateways": [
    { "name": "Team gateway", "url": "https://gateway.example.org", "kind": "manual", "engine_policy": "nexus" }
  ],
  "extensions": ["redhat.java"]
}
```

**Changing the format:** a new field means a new schema tag (`/v2`) and a parser that accepts both; reviewed by the
IDE maintainer. **Misconfiguration risk:** editing a file by hand to point a gateway somewhere else would make the IDE
send that gateway's key there once you add it; the preview shows the address of each
gateway, and the fingerprint of a certificate that comes with it, so read them before Apply.
