#!/usr/bin/env python3
"""single_instance_e2e.py -- checks the "one window per start" rule with the real program (plan row FQK-41).

Purpose: the Rust unit tests cover the lock and the marker; only the real program shows that a second start opens no
window. This script starts the built IDE on a virtual screen and checks:
  * `--version` says the version in tauri.conf.json, and an unknown option ends with code 2 before any file is made;
  * N second starts end by themselves, open no window and bring the first one to the front;
  * `--new-window` does open a second window and leaves the marker of the first alone;
  * closing the window removes the marker; after each of N kills the marker is left but reads "unknown", never "running".

Run it (Linux with X11 tools, not part of CI because it needs the whole program built):
    cd app/src-tauri && cargo build --locked && cd ../..
    xvfb-run -a python3 -I scripts/single_instance_e2e.py

Inputs: --binary (default: the debug build), --rounds (default 20). Outputs: one PASS or FAIL line per check, then a
count; exit code 0 only when all passed. Trust boundary: runs the given program as the current user; nothing is fetched.

Security: the program gets a fresh temporary data folder that is removed again, so no real settings are read or changed
(NIST SA-11). Only processes started here are ended. Commands are argument lists, never a shell (CWE-78).
Dependencies: Python standard library, libX11 (the program needs it too) and `xdotool` on PATH.
"""
import argparse
import ctypes
import fcntl
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TITLE = "NEXUS P2P IDE"
results = []


def check(name, ok, detail=""):
    """Prints and records one result."""
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}{f' -- {detail}' if detail else ''}", flush=True)


def wait(what, seconds=60):
    """Polls `what` until it is true or the time is over; returns its last value."""
    end = time.monotonic() + seconds
    while not (value := what()) and time.monotonic() < end:
        time.sleep(0.1)
    return value


def windows():
    """The ids of the IDE's visible top-level windows."""
    out = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", f"^{TITLE}$"], capture_output=True, text=True)
    return out.stdout.split()


def close(window):
    """Asks a window to close, as its close button does: the WM_DELETE_WINDOW message of X11 (ICCCM 4.2.8.1)."""
    x = ctypes.CDLL("libX11.so.6")
    x.XOpenDisplay.restype = ctypes.c_void_p
    x.XInternAtom.restype = ctypes.c_ulong
    x.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    x.XCloseDisplay.argtypes = [ctypes.c_void_p]

    class ClientMessage(ctypes.Structure):
        """XClientMessageEvent, padded to the size of XEvent (24 longs)."""
        _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", ctypes.c_int),
                    ("display", ctypes.c_void_p), ("window", ctypes.c_ulong), ("message_type", ctypes.c_ulong),
                    ("format", ctypes.c_int), ("data", ctypes.c_long * 5), ("pad", ctypes.c_long * 24)]

    screen = x.XOpenDisplay(None)
    event = ClientMessage(type=33, window=window, format=32)  # 33 = ClientMessage
    event.message_type = x.XInternAtom(screen, b"WM_PROTOCOLS", 0)
    event.data[0] = x.XInternAtom(screen, b"WM_DELETE_WINDOW", 0)
    x.XSendEvent(screen, window, 0, 0, ctypes.byref(event))
    x.XCloseDisplay(screen)  # sends what is queued


def status(folder):
    """The rule for readers (docs/features/single-instance.md): the lock decides, never the marker alone."""
    marker, lock = folder / "ide.running.json", folder / "ide.lock"
    held = False
    if lock.exists():
        with open(lock, "rb") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                held = True
    if not marker.exists():
        return "unknown" if held else "not running"
    return "running" if held else "unknown"


def main():
    args = argparse.ArgumentParser(description="Single-instance check with the real program")
    args.add_argument("--binary", type=pathlib.Path, default=ROOT / "app/src-tauri/target/debug/p2p-ide")
    args.add_argument("--rounds", type=int, default=20)
    args = args.parse_args()
    if sys.platform != "linux" or not os.environ.get("DISPLAY") or not shutil.which("xdotool"):
        sys.exit("needs Linux, xdotool and a screen: xvfb-run -a python3 -I scripts/single_instance_e2e.py")
    exe = str(args.binary.resolve(strict=True))
    conf = json.loads((ROOT / "app/src-tauri/tauri.conf.json").read_text())

    home = tempfile.mkdtemp(prefix="p2pide-single-")
    try:
        folder = pathlib.Path(home) / "data" / conf["identifier"]
        env = {k: os.environ[k] for k in ("PATH", "DISPLAY", "XAUTHORITY", "LANG") if k in os.environ}
        env |= {"HOME": home, "XDG_DATA_HOME": f"{home}/data", "XDG_CONFIG_HOME": f"{home}/config",
                "XDG_CACHE_HOME": f"{home}/cache", "XDG_RUNTIME_DIR": home, "NO_AT_BRIDGE": "1"}
        log = open(pathlib.Path(home) / "log.txt", "w+b")
        running = []

        def start(*options):
            p = subprocess.Popen([exe, *options], env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            running.append(p)
            return p

        def up():
            return status(folder) == "running" and len(windows()) == 1

        try:
            said = subprocess.run([exe, "--version"], env=env, capture_output=True, text=True, timeout=30)
            check("--version says the version of this build", said.stdout == f"p2p-ide {conf['version']}\n" and said.returncode == 0, said.stdout.strip())
            for bad in (["--open", "/etc"], ["file:///etc/passwd"], ["--new-window", "--version"]):
                r = subprocess.run([exe, *bad], env=env, capture_output=True, text=True, timeout=30)
                check("an option that is not on the list is refused", r.returncode == 2 and "/etc" not in r.stderr and not folder.exists(), r.stderr.strip())

            first = start()
            check("the first start opens one window and reads running", wait(up), status(folder))
            marker = (folder / "ide.running.json").read_bytes()
            check("the marker holds a version and a time only", sorted(json.loads(marker)) == ["schema", "startedAt", "version"])
            modes = {p.name: oct(p.stat().st_mode & 0o777) for p in folder.glob("ide.*")}
            check("lock and marker are for the owner only", set(modes.values()) == {"0o600"}, str(modes))

            ended = most = shown = 0
            for _ in range(args.rounds):
                second = start()
                end = time.monotonic() + 20
                while second.poll() is None and time.monotonic() < end:
                    most = max(most, len(windows()))
                ended += second.poll() == 0
                shown += bool(wait(lambda: not (folder / "ide.show").exists(), 5))
                most = max(most, len(windows()))
            check("a second start ends by itself", ended == args.rounds, f"{ended} of {args.rounds}")
            check("a second start never opens a window", most == 1, f"at most {most} window(s)")
            check("the first window took every request", shown == args.rounds and first.poll() is None, f"{shown} of {args.rounds}")
            log.flush()
            text = pathlib.Path(log.name).read_text(errors="replace")
            check("the first window was brought to the front", text.count("instance window_shown") >= 1, f"{text.count('instance window_shown')} times")

            extra = start("--new-window")
            check("--new-window opens a second window", wait(lambda: len(windows()) == 2))
            extra.kill()
            extra.wait()
            check("the extra window leaves the first one's marker alone", status(folder) == "running" and (folder / "ide.running.json").read_bytes() == marker)

            wait(up)
            close(int(windows()[0]))
            wait(lambda: first.poll() is not None, 20)
            check("closing the window removes the marker", first.poll() == 0 and status(folder) == "not running", f"{first.poll()} {status(folder)}")

            unknown = 0
            for _ in range(args.rounds):
                p = start()
                if wait(up):
                    p.send_signal(signal.SIGKILL)
                    p.wait()
                    unknown += status(folder) == "unknown"
            check("after a kill the marker reads unknown, and the next start takes over", unknown == args.rounds, f"{unknown} of {args.rounds}")
        finally:
            for p in running:
                # The helper processes of a killed window live a moment longer and still write into the folder.
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
            log.close()
    finally:
        def gone():
            shutil.rmtree(home, ignore_errors=True)
            return not os.path.exists(home)
        check("nothing is left behind", wait(gone, 10))
    print(f"{sum(results)} passed, {len(results) - sum(results)} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
