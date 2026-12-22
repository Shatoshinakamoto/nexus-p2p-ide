#!/usr/bin/env python3
"""check_settings.py -- reads a settings file of the editor and says what importing it would change.

Purpose: look into a file such as p2p-ide-settings.json before you import it, with nothing but Python. The page that
explains it is site/content/examples/settings-file.page. The format is described in docs/files/ide-settings-v1.md.

Usage:   python3 check_settings.py FILE [MINE]
           FILE  the settings file you were given
           MINE  optional: a file you exported on this computer, so that gateways you already have are named
Output:  a short list on the terminal. The program changes nothing and does not use the network.
Exit:    0 the file has the right form, 1 it has not, 2 wrong use or a file that cannot be read.

Trust boundary: both files are untrusted input. They are read as data and never run.

Security controls:
  * Only a regular file is read, never a link or a device, and at most 256 KiB of it (CWE-59, CWE-400).
  * Unknown keys, double keys and wrong types are refused, as the editor does it (CWE-20).
  * Addresses must be https, or http on this computer; user names, paths and % signs are refused (CWE-918).
  * An error names the place in the file, not the text that stood there (CWE-209).
  * Characters that are not printable are replaced before a name reaches the terminal (CWE-150).

Dependencies: the Python standard library only. Run with Python 3.11, 3.12 and 3.13.
"""

import json
import os
import re
import stat
import sys
import unicodedata

SCHEMA = "p2p-ide-settings/v1"
MAX_FILE = 256 * 1024
MAX_GATEWAYS = 32
MAX_EXTENSIONS = 200
MAX_CERTIFICATES = 64 * 1024
ENGINES = {"ollama", "nexus", "nexus-proxy", "nexus-native", "nexus-slice"}
POLICIES = ENGINES | {"auto", "mixed"}
# White space as the Rust core counts it. Python's own strip() would also remove four control characters.
SPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B)))
HOST = re.compile(r"[A-Za-z0-9.][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:.]+\]")
EXTENSION = re.compile(r"[a-z0-9_-]{1,64}\.[a-z0-9_-]{1,64}")
TIER = re.compile(r"[A-Za-z0-9_.-]{1,32}")


class Refused(Exception):
    """The file does not have the right form. The message is fixed text plus a place in the file."""


def read_file(path):
    """Returns the bytes of `path`. Raises OSError when it cannot be read and Refused when it is too large."""
    # SECURITY: Windows has no O_NOFOLLOW, so a link is also looked for by name before the file is opened (CWE-59).
    if os.path.islink(path):
        raise OSError("a link")
    # SECURITY: O_NOFOLLOW refuses a link that appears after that look, O_NONBLOCK keeps a pipe from blocking.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise Refused("the file is larger than 256 KiB")
    return data


def no_double_keys(pairs):
    """Builds one JSON object and refuses a key that is there twice (Python alone would keep the last one)."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Refused("a key is there twice")
    return result


def fields(value, place, needed, optional):
    """Checks that `value` is an object with all keys in `needed` and no others than those in `optional`."""
    if not isinstance(value, dict):
        raise Refused(f"{place} must be an object")
    if set(value) - set(needed) - set(optional):
        raise Refused(f"{place} has a key that does not belong there")
    if set(needed) - set(value):
        raise Refused(f"{place} lacks a key")


def text(value, place):
    """Returns `value` without white space at both ends, or refuses it when it is not text."""
    if not isinstance(value, str):
        raise Refused(f"{place} must be text")
    return value.strip(SPACE)


def check_url(value, place):
    """Returns the address in the short form the editor stores: scheme, host in small letters, optional port."""
    match = re.fullmatch(r"(https?)://([^/?#@\\% ]+)/?", text(value, place))
    if not match or len(value.strip(SPACE)) > 300:
        raise Refused(f"{place} must be https://host or https://host:port")
    scheme, rest = match.groups()
    host, colon, port = rest, "", ""
    if not rest.endswith("]"):
        head, colon, tail = rest.rpartition(":")
        host, port = (head, tail) if colon else (rest, "")
    port_ok = not colon or (re.fullmatch(r"[0-9]{1,5}", port) and 0 < int(port) < 65536)
    if not HOST.fullmatch(host) or host.startswith(".") or host.endswith("-") or not port_ok:
        raise Refused(f"{place} has a host or port that is not allowed")
    host = host.lower()
    # SECURITY: without https only this computer is allowed, so a key never crosses a network in the open.
    if scheme == "http" and host not in ("127.0.0.1", "localhost", "[::1]"):
        raise Refused(f"{place} must use https")
    return f"{scheme}://{host}:{int(port)}" if colon else f"{scheme}://{host}"


def check_route(value, place):
    """Checks the wish for the order of engines: climb-up, climb-down or custom: with one to eight steps."""
    if value in ("climb-up", "climb-down"):
        return
    steps = value[len("custom:"):].split(",")
    if not value.startswith("custom:") or len(value.encode()) > 256 or len(steps) > 8:
        raise Refused(f"{place} is not a known route")
    for step in steps:
        tier, slash, engine = step.partition("/")
        if (tier != "*" and not TIER.fullmatch(tier)) or (slash and engine not in ENGINES) or step == "*":
            raise Refused(f"{place} has a step that is not allowed")


def check_certificates(value, place):
    """Checks that the text holds whole certificates and nothing else. A private key is refused."""
    if not isinstance(value, str) or len(value.encode()) > MAX_CERTIFICATES or "PRIVATE KEY" in value:
        raise Refused(f"{place} must hold certificates only")
    inside, count = False, 0
    for line in filter(None, (part.strip(SPACE) for part in value.split("\n"))):
        if line == f"-----{'END' if inside else 'BEGIN'} CERTIFICATE-----":
            count += inside
            inside = not inside
        elif not inside or not re.fullmatch(r"[A-Za-z0-9+/=]+", line):
            raise Refused(f"{place} must hold certificates only")
    if inside or not count:
        raise Refused(f"{place} must hold certificates only")


def check_gateway(entry, place):
    """Checks one gateway and returns it as a dictionary with the short form of its address."""
    fields(entry, place, ("name", "url", "kind"), ("ca_pem", "engine_policy", "route"))
    name = text(entry["name"], f"{place}.name")
    if not 1 <= len(name) <= 64 or any(unicodedata.category(c) == "Cc" for c in name):
        raise Refused(f"{place}.name must be 1 to 64 characters on one line")
    if entry["kind"] not in ("public", "manual"):
        raise Refused(f"{place}.kind must be public or manual")
    if entry.get("ca_pem") is not None:
        check_certificates(entry["ca_pem"], f"{place}.ca_pem")
    wishes = {}
    for key in ("engine_policy", "route"):
        wishes[key] = "" if entry.get(key) is None else text(entry[key], f"{place}.{key}")
    if wishes["engine_policy"] and wishes["engine_policy"] not in POLICIES:
        raise Refused(f"{place}.engine_policy is not a known engine")
    if wishes["route"]:
        check_route(wishes["route"], f"{place}.route")
    return {**entry, **wishes, "name": name, "url": check_url(entry["url"], f"{place}.url")}


def check(data):
    """Checks the bytes of a settings file. Returns (gateways, extensions) or raises Refused."""
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=no_double_keys)
        json.dumps(root, ensure_ascii=False).encode("utf-8")  # half of a character pair is not valid text
    except (ValueError, RecursionError):
        raise Refused("this is not a JSON file") from None
    fields(root, "the file", ("schema", "exported_at"), ("gateways", "extensions"))
    if root["schema"] != SCHEMA:
        raise Refused("this is not a settings file of version 1")
    when = root["exported_at"]
    if type(when) is not int or not -(2**63) <= when < 2**63:
        raise Refused("exported_at must be a whole number")
    gateways, extensions = root.get("gateways", []), root.get("extensions", [])
    if not isinstance(gateways, list) or not isinstance(extensions, list):
        raise Refused("gateways and extensions must be lists")
    if len(gateways) > MAX_GATEWAYS or len(extensions) > MAX_EXTENSIONS:
        raise Refused("the file lists too many gateways or extensions")
    if not all(isinstance(e, str) and EXTENSION.fullmatch(e) for e in extensions):
        raise Refused("an extension must be written like namespace.name, in small letters")
    return [check_gateway(g, f"gateways[{i}]") for i, g in enumerate(gateways)], extensions


def show(value):
    """Makes a name safe to print."""
    # SECURITY: an invisible or steering character becomes "?" so a name cannot pretend to be another (CWE-150).
    return "".join(c if c.isprintable() else "?" for c in value)


def main(arguments):
    """Runs the check and prints the answer. Returns the exit code."""
    if len(arguments) not in (1, 2):
        print("usage: python3 check_settings.py FILE [MINE]", file=sys.stderr)
        return 2
    try:
        gateways, extensions = check(read_file(arguments[0]))
        mine = check(read_file(arguments[1])) if len(arguments) == 2 else ([], [])
    except OSError:
        print("a file cannot be read (it must be a normal file, not a link)", file=sys.stderr)
        return 2
    except Refused as reason:
        print(f"not a valid settings file: {reason}")
        return 1
    saved = {g["url"] for g in mine[0]}
    print(f"valid settings file: {len(gateways)} gateways, {len(extensions)} extensions, no keys")
    for g in gateways:
        # The editor tells gateways apart by their address, not by their name.
        print(f"  {'already saved' if g['url'] in saved else 'would add'}: {show(g['name'])}")
        print(f"      address {g['url']} ({g['kind']})")
        if g["engine_policy"] or g["route"]:
            print(f"      engine {g['engine_policy'] or 'not set'}, route {g['route'] or 'not set'}")
        if g.get("ca_pem") is not None:
            print("      brings its own certificate")
        saved.add(g["url"])
    for name in extensions:
        print(f"  {'already installed' if name in mine[1] else 'to install yourself'}: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
