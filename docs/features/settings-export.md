# Move settings: export, import and share codes (HX-16)

## 1. Overview

**Gateways → Move settings** saves the IDE's setup to a JSON file and loads it on another computer: saved gateways,
each one's routing choice (I8a), and the list of Open VSX extensions. Keys never go in the file. Instead of a file,
the person can also make a short **share code** (16 hex digits) that works through the active P2P-AI gateway's
settings-share relay, end-to-end encrypted, like NEXUS Desktop's Settings › Backup.

Idea credit: NEXUS Engine settings export (`settings_bundle.rs`, settings-export thread). Code is new.

## 2. How it works

```mermaid
flowchart LR
  A[Export to file] -->|core settings_io::export| F[(p2p-ide-settings.json)]
  F -->|OS dialog, 256 KiB cap| P[settings_io::parse + preview]
  P -->|person presses Apply| X[settings_io::apply: add gateways WITHOUT keys + routing]
```

- `core/src/settings_io.rs`: `export`, `parse`, `preview`, `apply`; format in [files/ide-settings-v1.md](../files/ide-settings-v1.md).
- `app/src-tauri/src/settings_io.rs`: commands `settings_export`, `settings_import_preview`, `settings_import_apply`.
- `app/src/components/SettingsMove.tsx`: the section in the Gateways side bar.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Keys or tokens leak through the file | The bundle type has no key/account/id field; test asserts a saved key is absent | CWE-312, CWE-522 |
| A crafted file adds a bad gateway | Same checks as typing it in (`check_name`, `check_url` https-only except loopback dev, `check_ca`, `check_prefs`); unknown fields refused; schema tag must match | CWE-20, CWE-918, CWE-295, CWE-113 |
| A file turns a public gateway into a private-address one | `public` stays `public` (public addresses only); everything else is `manual` | CWE-918 |
| A file or preset brings its own CA, whose owner could read the traffic to that gateway | the preview names the gateway, its address and the SHA-256 of each certificate, and says that the IDE would trust only that one for it | CWE-295, CWE-451 |
| Silent changes | Preview first; Apply only adds new URLs, never edits or replaces; webview copy re-validated in Rust | CWE-602, NIST CM-3 |
| Code arrives through the file | Extension ids are only listed; install stays in Extensions with Open VSX checks | CWE-494 |
| Big files | 256 KiB, 32 gateways, 200 extension ids | CWE-400 |
| Path tricks | Files chosen in the OS dialog; regular files only | CWE-22, CWE-59 |

Exports and imports are written to the audit log as words only (NIST AU-2).

## 4. How to use it

1. **Gateways → Move settings → Export to file**, pick where to save.
2. On the other computer: **Import from file**, read the preview, press **Apply**.
3. Add each new gateway's key (or link the account), then install the listed extensions from **Extensions**.

## 5. Dependencies

`ring` 0.17.14 became a direct dependency of core for AES-256-GCM and HKDF (it was already in both lockfiles through
rustls, so no new code is downloaded). `cargo audit` 2026-12-08: core no vulnerabilities; Tauri 0 vulnerabilities,
6 allowed unmaintained-crate warnings (GTK3 stack), run `2026-12-08_080238Z_security-sca_3a0229b`. `cargo audit` on core 2026-12-08: no vulnerabilities (see the test run note).

## 6. Limitations and known risks

- TandemForge and NEXUS entries are not exported (each computer finds its own).
- Account links are not exported; link again on the new computer.
- The file holds gateway URLs and pinned CA certificates (not secret, but they describe your setup): keep it private.
- Share codes work only between computers that use the same gateway, and only when its owner turned the relay on
  (`GATEWAY_SETTINGS_SHARES=open|keys`, off by default). A 64-bit code can be guessed online only, bounded by one use,
  one day and the gateway's rate limits (accepted risk, SECURITY-LOG).

## 6a. Share codes

- **Make a share code** (Move settings): exports the same bundle, encrypts it and stores it on the active gateway for
  **one use and one day**. The code (`xxxx-xxxx-xxxx-xxxx`) and a private revoke token are shown once.
- **Open code**: type the code on the other computer (same gateway active). It fetches (using the one use), decrypts,
  validates with the same parser as a file, and shows the same preview before **Apply**.
- **Revoke** removes it early (sends the revoke token; the gateway stored only its SHA-256).

How it is built (`core/src/settings_share.rs`, `Client::share_put/get/delete`, Tauri `settings_share_create/open/revoke`):

| Piece | Value (compatible with NEXUS `settings_pack.rs` / `settings_share.rs`) |
|---|---|
| Code | 8 random bytes from the OS CSPRNG, shown as 16 hex in groups of four |
| Lookup id | first 16 bytes of SHA-256(`"nexus-settings share id v1\0"` ‖ code), 32 hex |
| Envelope | `NXE` ‖ 1 ‖ kdf 1 ‖ rounds 0 (u32 LE) ‖ salt 16 ‖ IV 12 ‖ AES-256-GCM ciphertext+tag; header = AAD |
| Key | HKDF-SHA256(salt, code, info `"nexus-settings envelope v1 aes-256-gcm"`) |
| Relay | P2P-AI `PUT/GET/DELETE /v1/settings-shares/{id}` with `X-Share-Expires`, `X-Share-Max-Uses`, `X-Share-Revoke-Hash` / `-Token` |

Security: vetted primitives from `ring` (NIST SP 800-38D, RFC 5869; CWE-327), fresh salt and IV per share (CWE-329),
header bound as AAD (CWE-345), only lookup id + ciphertext + token hash reach the gateway (SC-8, SC-28, CWE-311,
CWE-640), envelope capped at 256 KiB (CWE-400), codes and tokens never logged (CWE-532), opened bytes still go through
`settings_io::parse` (CWE-20). A NEXUS code opens here but is refused as "not an IDE settings file".

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| this is not a settings file of the IDE (or it has a bad entry) | Wrong schema, unknown field, a name that stands twice, or a value that fails the normal checks. |
| the settings file lists too many gateways or extensions | Over 32 gateways or 200 ids. |
| "Will add: nothing new" | Every gateway URL is already saved. |
| this gateway does not keep settings shares | The gateway's owner has `GATEWAY_SETTINGS_SHARES=off` (default). |
| no share for that code here | Wrong code, expired, already used, revoked, or made on another gateway. |
| wrong code, or the shared settings were changed | The envelope did not open with this code. |

## 8. Test evidence

- [`2026-12-08_075529Z_settings-io_92179f9`](../../HistoryTest/runs/2026-12-08_075529Z_settings-io_92179f9/RUN.md): core lib 184 passed, 0 failed.
- [`2026-12-08_075545Z_ui-smoke_92179f9`](../../HistoryTest/runs/2026-12-08_075545Z_ui-smoke_92179f9/RUN.md): UI smoke 154 passed, 0 failed.
- [`2026-12-08_080153Z_settings-share_3a0229b`](../../HistoryTest/runs/2026-12-08_080153Z_settings-share_3a0229b/RUN.md): core lib 189 passed, 0 failed (share codes, tamper checks, relay client).
- [`2026-12-08_080205Z_settings-share-relay_3a0229b`](../../HistoryTest/runs/2026-12-08_080205Z_settings-share-relay_3a0229b/RUN.md): real P2P-AI gateway relay, 4/4 PASS (round trip, use limit, revoke, ciphertext only, off mode).
- [`2026-12-08_080205Z_settings-envelope-xcheck_3a0229b`](../../HistoryTest/runs/2026-12-08_080205Z_settings-envelope-xcheck_3a0229b/RUN.md): independent Python check of the envelope, 3/3.
- [`2026-12-08_080210Z_ui-smoke_3a0229b`](../../HistoryTest/runs/2026-12-08_080210Z_ui-smoke_3a0229b/RUN.md): UI smoke 156 passed, 0 failed.
