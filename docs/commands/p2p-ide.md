# `p2p-ide` - the IDE's own command line

**Purpose.** Starts the IDE, prints its version, or opens an extra window. Built 2026-12-26 (plan row FQK-41;
[features/single-instance.md](../features/single-instance.md)).

**Synopsis.**
```
p2p-ide
p2p-ide --version
p2p-ide --new-window
```
**Privileges.** An ordinary user; never needs an administrator.

## Options
| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| (none) | | | Opens the window. When the IDE already runs, shows its window and ends | |
| `--version` | none | off | Prints `p2p-ide <version>` and ends. No window, no network, no file | |
| `--new-window` | none | off | Opens a window even when the IDE already runs | The extra window writes no marker |

There are no short forms. One option at a time. Anything else, a path or a link for example, is refused, so nothing that
another program puts on the command line can reach the editor (CWE-88).

## Environment, exit codes, output
No environment variable is read for these options.

| Exit code | Meaning |
|---|---|
| 0 | The window was closed, the version was printed, or the first window was asked to show itself |
| 2 | An option that does not exist |

`--version` writes one line to standard output. Refusals and audit lines go to standard error. A Windows release build is a
window program: a plain console shows nothing, and another program, or `p2p-ide --version | more`, should get the line. That
is **not tested yet**; everything here was checked on Linux.

## Examples
```
p2p-ide --version                 # p2p-ide 0.1.0
p2p-ide                           # the one window
p2p-ide --new-window              # a second one, for another folder
```
