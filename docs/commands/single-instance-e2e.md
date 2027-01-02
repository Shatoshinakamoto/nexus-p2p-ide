# `scripts/single_instance_e2e.py` - one window per start, with the real program

**Purpose.** Starts the built IDE on a virtual screen and checks the rules of
[features/single-instance.md](../features/single-instance.md): the version text, refused options, N second starts that
open no window, the extra window, a normal end, and N kills after which the marker reads "unknown". It is not part of CI,
because it needs the whole program built.

**Synopsis.**
```
cd app/src-tauri && cargo build --locked && cd ../..
xvfb-run -a python3 -I scripts/single_instance_e2e.py [--binary FILE] [--rounds N]
```
**Privileges.** An ordinary user. Linux only. Needs `xvfb`, `xdotool` and the WebKitGTK packages.

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--binary` | file | `app/src-tauri/target/debug/p2p-ide` | The program to check | It is run as you: give only a build of your own |
| `--rounds` | number | `20` | Second starts, and kills | |
| `-h`, `--help` | none | | Prints the usage text | |

From `xvfb-run`: `-a` picks a free display number. From `python3`: `-I` ignores user packages and `PYTHON*` variables.

**Environment.** Reads `DISPLAY` and `XAUTHORITY` (set by `xvfb-run`), `PATH` and `LANG`. The program gets a fresh
temporary home and data folder, removed at the end; your own settings are not read. Only processes started by the script
are ended.

**Output and exit codes.** One `PASS` or `FAIL` line per check and a count. 0 = all passed, 1 = something failed or a tool
is missing.

**Example.**
```
xvfb-run -a python3 -I scripts/single_instance_e2e.py --rounds 3     # a quick look
```
