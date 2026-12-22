# `community-publish.json` - the program the Publish tab uses

- **What:** which `nexus-share` program packs, cleans and signs community packages
  ([features/community-panel.md](../features/community-panel.md)).
- **Where:** the app's data folder ([files/app-data.md](../files/app-data.md)). Read and written only by
  `core/src/community_publish.rs`; the webview cannot name a path.
- **Format:** JSON, at most 16 KiB, unknown keys refused. Written with an atomic replace, 0600 on Unix.
- **Added:** 2026-12-22, CSH-23.
- **How to change it:** Community hub > Publish > **Choose nexus-share…** (OS dialog) or **Use PATH instead**. It is read
  again for every step, so there is nothing to reload.

| Key | Type | Default | Allowed values | Required | Description |
|---|---|---|---|---|---|
| `tool_path` | string | `""` | empty, or an absolute path to a `nexus-share` program | no | Empty: use the first usable `nexus-share` (`nexus-share.exe` on Windows) in an absolute PATH entry |

**Order.** A set `tool_path` wins. If it is missing, damaged or unsafe, publishing stops with the reason; the IDE does
not quietly use another program from PATH.

**Security impact.** The IDE runs this program with your rights (CWE-426, NIST CM-7). Before every use the file must be a
regular file outside the open folder (links are resolved first), runnable and not writable by group or others (Unix), or
an `.exe` (Windows); it must also print `nexus-share`'s usage text. That last check catches mistakes, not a malicious
program: choose only a program you built or got from NEXUS. Recommended: a copy in a folder only you or an administrator
can write. The file holds no secret; the publisher key stays in `~/.nexus/share-keys`.

Example:

```json
{ "tool_path": "/usr/local/bin/nexus-share" }
```
