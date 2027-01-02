# Per-Workspace Lock & Multi-Window Lease

Roadmap domain **D01**. Audit (2026-12-19) item **#12**, previously **MISSING** — two IDE windows could open the same folder and both write to it, so an agent edit in one and a hand edit in the other could silently clobber each other.

> **In the app since 2026-12-26:** a window takes the lease when a folder opens and renews it every 10 seconds
> (`app/src-tauri/src/lease.rs`). A second window on the same folder gets a yellow line that says so. Nothing is blocked, and
> each save still checks that the file on disk did not change. The lease is given back when a folder is left and when the app
> ends; after a crash the notice goes away by itself within about a minute. A second window comes only from a start with
> `--new-window` ([single-instance.md](single-instance.md)).

## 1. Overview

`core/src/workspace_lock.rs` gives one window a time-limited, self-renewing **lease** on a workspace folder. When a second window opens the same folder it sees the live holder and can warn the person ("This folder is open in another window") instead of racing it. If the holding window crashes, its lease goes stale after a short TTL and another window can take over — a crash never locks a folder forever.

This is **advisory, best-effort, single-machine** coordination between this app's own windows. It is not an OS mandatory lock and does not stop an unrelated process from writing to the folder.

## 2. How it works

```mermaid
sequenceDiagram
    participant W1 as Window 1
    participant L as data_dir/locks/<key>.lease
    participant W2 as Window 2
    W1->>L: acquire() create_new (O_EXCL) -> writes record
    Note over W1: renew() every < TTL
    W2->>L: acquire() -> file exists, read record
    alt holder live (age <= TTL)
        L-->>W2: Busy { holder_window, pid, age }
    else holder stale (age > TTL) or corrupt
        W2->>L: remove + create_new -> takeover
        Note over W1: next renew() sees a different id -> Busy (must stop)
    end
    W1->>L: release() (ownership-checked remove) on clean close
```

- The lease file lives in the **app data folder** (`data_dir`, supplied by the shell — the same folder `chats`, `localbox` and run caches use), **not** inside the person's workspace, so it never pollutes or gets committed to their repo. Every window of the app shares `data_dir`, which is how they see each other's leases.
- The file is named by `projects::folder_key(root)` — a SHA-256 prefix of the canonical workspace path — so **no path, user name or other PII is written** (CWE-532/200).
- The record is `{schema, key, window_id, pid, acquired_unix, renewed_unix}`. A holder renews `renewed_unix` on a timer; the lease is live while `now - renewed_unix <= LEASE_TTL_SECS` (30 s).

### API

```rust
use p2p_ide_core::{workspace::Workspace, workspace_lock};

let ws = Workspace::open(folder)?;
let window_id = workspace_lock::new_window_id();      // once per window
match workspace_lock::acquire(data_dir, ws.root(), &window_id,
                              std::process::id(), workspace_lock::now_unix()) {
    Ok(lease) => { /* open normally; call lease.renew(now) on a timer < 30s */ }
    Err(workspace_lock::LockError::Busy { holder_pid, age_secs, .. }) => {
        // warn the person; offer "open read-only" or "force new window"
    }
    Err(e) => { /* e.message() — fail closed: do not open for writing */ }
}
// on clean window close:
lease.release(workspace_lock::now_unix())?;
```

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Two windows both claim the lease (race) | Claimed with `create_new` (O_CREAT\|O_EXCL): only one window can create the file; the loser reads the winner's record. | CWE-362 |
| A second writer slips in when the lock state is unreadable | **Fail closed**: `acquire` returns `Busy`/`Io` rather than granting the lease on any read/parse error; `renew` returns `Busy` if the file is no longer ours. | CWE-667 |
| A crashed holder locks the folder forever | Lease TTL: a holder that stops renewing goes stale and is taken over; a corrupt/empty file (crash mid-write) is treated as stale. | NIST SC-5 (availability) |
| Symlink swapped in for the lease file | The lease file is refused if it is a symlink or non-regular file (`symlink_metadata` check); `create_new` cannot be redirected through a link. | CWE-59 |
| Huge lease file exhausts memory | Read bounded to `MAX_LEASE_BYTES` (4 KiB). | CWE-400 |
| One window forging/guessing another's id | `window_id` is 128 bits from the OS CSPRNG (`getrandom`). | CWE-330 |
| Partial record seen by a reader | Record updates are atomic (temp file + rename). | CWE-362 |
| PII in the lock | Only a path **hash**, pid, random id and timestamps are stored — never the path, user name or a secret. | CWE-532/200 |
| Clock skew makes a live lease look stale | A `renewed_unix` in the future (clock went backwards) is treated as live, never stale. | — |

No new dependency: `std`, `serde`/`serde_json`, `getrandom` (already in the tree via `ring`), and the in-tree `projects::folder_key`.

## 4. How to use it

Acquire on folder open; show the `Busy` holder info in the UI with choices (open read-only, or force a new window after the user confirms the other is gone). Renew on a timer comfortably inside the 30 s TTL (e.g. every 10 s). Release on clean window close. See the API snippet in §2.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `serde` / `serde_json` | 1.0.228 / 1.0.157 | lease record (de)serialisation | re-verify with `cargo audit` |
| `getrandom` | 0.2.17 | 128-bit window id from the OS CSPRNG | re-verify with `cargo audit` |
| `std`, `projects::folder_key` | — | atomic file ops, path key | n/a |

No crate added for this feature.

## 6. Limitations & known risks

- **Advisory, not mandatory.** It coordinates this app's windows; it does not prevent any other process from writing to the folder.
- **Best-effort takeover race.** The `create_new` claim is atomic, but stale-lease takeover (remove + re-claim) has a tiny window in which two windows racing for a *just-expired* lease could both proceed. The loser detects this on its next `renew` (its id is gone) and must stop writing. Mitigation: renew well inside the TTL so a live lease is never seen as stale.
- **Single machine.** A networked or shared file system (where `create_new`/`rename` atomicity and clocks are unreliable) is out of scope.
- **Dropping a `Lease` does not release it** — this is deliberate, so a crash and a clean-but-forgotten close both fall back to the TTL. Call `release` on clean close to free the folder immediately.

## 7. Troubleshooting

- *"This folder is open in another window" but no other window is open.* The previous window likely crashed; wait up to `LEASE_TTL_SECS` (30 s) and retry, or the UI can offer "force open" (which takes over the stale lease).
- *Two windows both seem to be editing.* They raced for a just-expired lease; the one whose `renew` returns `Busy` should drop to read-only. Renew more often (well inside the TTL).
- *Lease files pile up in `data_dir/locks/`.* A stale `*.lease` is harmless (ignored after the TTL and reclaimed on next open); clean close removes them. They contain no secrets.

## 8. Test evidence

- `core/src/workspace_lock.rs` unit tests (10): first-window acquire + second-window Busy; same-window re-acquire; stale takeover after TTL; renew blocks takeover; release lets another window in immediately; renew-after-takeover reports Busy (fail closed); independent leases per folder; corrupt file treated as stale; clock-backwards never makes a lease stale; window id is 128-bit unique hex.
- Run: see [HistoryTest](../../HistoryTest/README.md), linked from `docs/CHANGELOG.md`.
