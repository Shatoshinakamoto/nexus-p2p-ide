#!/usr/bin/env python3
"""
File:    site/examples/files/project-notes/check_notes.py
Purpose: Checks a folder of repository notes with the rules that NEXUS P2P IDE uses (core/src/repo_memory.rs), before
         the notes go into the app. With --ask it also shows which notes the app would add to a message.
Inputs:  the path of a folder with notes (*.md); a message (--ask); the path of a repository (--store-name).
Outputs: a table on standard output. Exit code 0: every note is fine. 1: at least one problem. 2: wrong use.
         The program writes no file and uses no network.
Trust boundary: file names and file text are not trusted. They may come from a colleague or from a download.
Security controls:
  - CWE-22 / CWE-73:   a note name must match a short allow-list, so a name can never lead to another folder.
  - CWE-59 / CWE-367:  links are refused, and the kind of the file is checked again on the open file.
  - CWE-400:           limits on the number of folder entries, notes, bytes and search words.
  - CWE-532:           a line that looks like a secret is reported by its number. Its text is never printed.
  - CWE-117 / CWE-150: control characters are removed from names and titles before they are printed.
Dependencies: Python 3.11 or newer, standard library only (nothing to install, nothing to keep up to date).
Limits: a copy of rules, not the app itself. If the two disagree, the app is right. Since 26 December 2026 the app looks
        closer at the value after a name such as "password": it lets placeholders pass that are reported here, and it
        finds a few forms that are not known here.
"""
import argparse
import bisect
import hashlib
import math
import os
import re
import stat
import sys
import unicodedata
from collections import Counter

# The numbers of core/src/repo_memory.rs, under the same names.
INDEX_NAME = "MEMORY.md"
MAX_NOTES = 200
MAX_NOTE_BYTES = 32 << 10
MAX_STEM = 64
MAX_SCAN = 2000
INDEX_BUDGET = 4000
RECALL_BUDGET = 6000
MAX_RECALL_NOTES = 5
MIN_RECALL_PIECE = 200
MAX_QUERY_TERMS = 32
MAX_QUERY_CHARS = 4000

# Names that Windows treats as devices, also with an ending such as ".md".
DEVICES = {"con", "prn", "aux", "nul"} | {f"{d}{n}" for d in ("com", "lpt") for n in range(10)}

# Words that are too common to tell notes apart. They are left out of a question.
STOP = set(
    "the and for are but not you all can was one our out has have how what when where which who why with this that "
    "from into is it to of in on at be do an as or please".split()
)

# Beginnings of well-known keys: (beginnings, kind of characters that follow, how many of them at least).
TOKEN, UPPER, ALNUM = rb"[A-Za-z0-9_-]", rb"[A-Z0-9]", rb"[A-Za-z0-9]"
PREFIXES = [
    (rb"ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-ant-|sk-|dop_v1_", TOKEN, 20),
    (rb"xoxb-|xoxp-|xoxa-|xoxr-|xoxs-", TOKEN, 10),
    (rb"glpat-", TOKEN, 18), (rb"AIza", TOKEN, 30), (rb"Bearer ", rb"[A-Za-z0-9_.+/~=-]", 16),
    (rb"AKIA|ASIA", UPPER, 16),
    # Added on 26 December 2026 with the editor: Hugging Face, npm, PyPI, Docker, Stripe and Slack addresses.
    (rb"hf_", ALNUM, 30), (rb"npm_", ALNUM, 36), (rb"pypi-", TOKEN, 50), (rb"dckr_pat_", TOKEN, 20),
    (rb"sk_live_|sk_test_|rk_live_|rk_test_|whsec_", ALNUM, 16), (rb"hooks\.slack\.com/services/", rb"[A-Za-z0-9_/-]", 20),
]
# SECURITY: the part after the beginning is only looked at, for a fixed length, so the search time grows in step with
# the text (CWE-1333).
KEYS = [re.compile(rb"(?:%s)(?=%s{%d})" % row) for row in PREFIXES]
# Names that say "a secret follows". The rules of core/src/secret_redactor.rs, under the same names.
SECRET_WORDS = set("password passwd passphrase passcode pwd pass secret token apikey credential credentials".split())
SECRET_WORDS.add("authorization")
KEY_WORDS = set("api access secret private auth encryption signing account master service client license".split())
TRAILING_WORDS = set("base prod production dev development staging test old new value string".split())
# Values that are code or a placeholder, not a secret.
NOT_SECRET = set("none null nil undefined true false string str string? bool boolean number int any option<string> &str "
                 "required optional removed redacted hidden placeholder".split())
LOOKUPS = ("os.environ", "os.getenv(", "process.env.", "env::var(", "std::env::", "env.")
NAME = re.compile(rb"[A-Za-z0-9_.-]+")
LONG_VALUE = 8
MAX_SPAN = 8192
JWT = re.compile(rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_.-]*")


def name_ok(name: str) -> bool:
    """Tells whether the app accepts `name` as the name of a note.

    Allowed: "MEMORY.md", or 1 to 64 of a-z, 0-9, "-" and "_" (the first one a letter or digit) and then ".md".
    Security: an allow-list. No separator, dot or drive letter can pass (CWE-22, CWE-73).
    """
    if name == INDEX_NAME:
        return True
    if not name.endswith(".md"):
        return False
    stem = name[:-3]
    # fullmatch, not match with "$": "$" would also accept a line end after the name.
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,%d}" % (MAX_STEM - 1), stem):
        return False
    # "memory.md" would be the same file as MEMORY.md on Windows and macOS.
    return stem not in DEVICES and stem != "memory"


def clean(text: str) -> str:
    """Returns the text as the app keeps it.

    Control characters other than line end and tab are dropped, and so are the hidden signs that change the reading
    direction. Such signs can make a text look different from what it says (CWE-117). The result ends with one line
    end, or is empty when nothing readable is left.
    """
    def keep(c: str) -> bool:
        if c in "\n\t":
            return True
        hidden = "\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069"
        return unicodedata.category(c) != "Cc" and not hidden

    kept = "".join(c for c in text if keep(c)).rstrip()
    return kept + "\n" if kept.strip() else ""


def title_of(name: str, text: str) -> str:
    """The first line with text, without heading signs, at most 80 characters. Without one: the name."""
    for line in text.split("\n"):
        line = line.lstrip("#").strip()
        if line:
            return line[:80]
    return name[:-3]


def name_words(name: str) -> list:
    """The words of a name in small letters: cut at "_", "-", "." and before a capital letter that follows a small one.

    Numbers at the end of a word are dropped, so api-key-2 gives "api" and "key".
    """
    parts = re.split(r"[_.-]|(?<=[a-z])(?=[A-Z])", name)
    return [w for w in (part.lower().rstrip("0123456789") for part in parts) if w]


def is_secret_name(name: str) -> bool:
    """True when a name such as DB_PASSWORD, secretAccessKey or api-key-2 says that its value is a secret.

    The word must stand at the end, so max_tokens and password_hint are left alone.
    """
    words = name_words(name)
    while len(words) > 1 and words[-1] in TRAILING_WORDS:
        words.pop()
    if not words:
        return False
    return words[-1] in SECRET_WORDS or (words[-1] == "key" and len(words) > 1 and words[-2] in KEY_WORDS)


def is_not_a_secret(value: str) -> bool:
    """True for a value that is code or a placeholder: an empty word, a type, a variable, or a mask such as ****."""
    low = value.lower()
    return (
        low.rstrip(")}]|") in NOT_SECRET
        or value.startswith("[REDACTED:")
        or not value.strip("*")
        or re.fullmatch(r"\$\{[A-Za-z0-9_]+\}|\$[A-Z0-9_]+", value) is not None
        or low.startswith(LOOKUPS)
    )


def assigned_values(data: bytes) -> list:
    """The places of values that follow a secret name: DB_PASSWORD=x, "password": "x", api_key: x, --token x.

    A value of 8 bytes or more always counts. A shorter one counts when it is quoted, follows "=" directly, or has a
    digit, so that sentences and type names stay out.
    Security: one pass over the names, and a value is read for at most 8,192 bytes (CWE-400, CWE-1333).
    """
    def at(i: int) -> int:
        return data[i] if i < len(data) else 0

    def after_quote(i: int) -> tuple:
        """Steps over a quote, also one written as \\" inside JSON. Returns (next place, quote), or (i, 0) without one."""
        j = i
        while at(j) == 0x5C:  # a backslash
            j += 1
        return (j + 1, at(j)) if at(j) in b"\"'`" else (i, 0)

    out, pos = [], 0
    while m := NAME.search(data, pos):
        pos, name = m.end(), m.group().decode("ascii")
        if len(name) > 256 or not is_secret_name(name):
            continue
        v = named = after_quote(pos)[0]
        while at(v) in (0x20, 0x09):
            v += 1
        spaced, option = v > named, name.startswith("--")
        if at(v) in (0x3D, 0x3A):  # "=" or ":", also ":=", "==" and "=>"
            direct = at(v) == 0x3D and not spaced
            v += 1
            while at(v) in (0x3D, 0x3E):
                v, direct = v + 1, False
        elif option and spaced:
            direct = True  # an option of a command takes its value after a space
        else:
            continue
        while at(v) in (0x20, 0x09):
            v, direct = v + 1, direct and option
        start, quote = after_quote(v)
        # The value of an Authorization line has two words ("Basic x"), so it goes on to the end of the line.
        whole = name_words(name)[-1] == "authorization"
        ends = b"\r\n" + (bytes([quote]) if quote else b"\"'`,;" if whole else b"\"'`,; \t")
        end = start
        while end < min(start + MAX_SPAN, len(data)) and data[end] not in ends:
            end += 1
        # The backslash of an escaped closing quote is not part of the value.
        while quote and end > start and at(end) in b"\"'`" and data[end - 1] == 0x5C:
            end -= 1
        while end < len(data) and end > start and data[end] & 0xC0 == 0x80:
            end -= 1  # do not cut a letter of several bytes in two
        value = data[start:end].decode("utf-8")
        assigned = quote or direct or any(c in "0123456789" for c in value)
        if value.strip() and not is_not_a_secret(value.strip()) and (end - start >= LONG_VALUE or assigned):
            out.append(start)
            pos = max(pos, end)
    return out


def address_passwords(data: bytes) -> list:
    """The places of passwords in addresses: scheme://user:password@host. At most 512 bytes of each are looked at."""
    out, pos = [], data.find(b"://")
    while pos != -1:
        start = pos + 3
        part = re.match(rb"[^ \t\n\r\f/\"'<>`?#]*", data[start:start + 512]).group()
        user, colon, rest = part.rpartition(b"@")[0].partition(b":")
        if colon and rest and not is_not_a_secret(rest.decode("utf-8", "replace")):
            out.append(start + len(user) + 1)
        pos = data.find(b"://", pos + 1)
    return out


def secret_lines(text: str) -> list:
    """The numbers of the lines that look like a key, token or password (sorted, each once).

    Security: returns line numbers only, never the text (CWE-532). It knows some well-known forms and nothing else:
    an empty list does not mean that a note holds no secret.
    """
    data = text.encode("utf-8")
    starts = set()
    for pattern in KEYS:
        starts.update(m.start() for m in pattern.finditer(data))
    starts.update(assigned_values(data))
    starts.update(address_passwords(data))
    starts.update(m.start() for m in JWT.finditer(data) if m.group().count(b".") >= 2 and len(m.group()) >= 20)
    # A block "BEGIN ... PRIVATE KEY ... END". The dashes are put together here, so this file holds no key header.
    dashes = b"-" * 5
    pos = data.find(dashes + b"BEGIN ")
    while pos != -1:
        head = data.find(b"PRIVATE KEY" + dashes, pos, pos + 8192)
        if head != -1 and data.find(dashes + b"END", head + 16, head + 16 + 8192) != -1:
            starts.add(pos)
        pos = data.find(dashes + b"BEGIN ", pos + 1)
    ends = [i for i, c in enumerate(data) if c == 10]
    return sorted({bisect.bisect_left(ends, s) + 1 for s in starts})


def check_text(text: str) -> tuple:
    """Checks the text of one note. Returns (cleaned text, "") or ("", the reason why the app refuses it)."""
    # SECURITY: the raw size is limited first, so the cleaning never works on a huge input (CWE-400).
    if len(text.encode("utf-8")) > 4 * MAX_NOTE_BYTES:
        return "", "larger than 32 KiB; split it"
    text = clean(text)
    if not text:
        return "", "holds no text"
    if len(text.encode("utf-8")) > MAX_NOTE_BYTES:
        return "", "larger than 32 KiB; split it"
    lines = secret_lines(text)
    if lines:
        return "", f"looks like it holds a secret in line {', '.join(map(str, lines[:5]))}; take it out"
    return text, ""


def read_note(path: str) -> tuple:
    """Reads one file as untrusted bytes. Returns (text, "") or ("", the reason why the app skips it).

    Security: a plain file only, never through a link (CWE-59), and checked again on the open file, so a swap between
    the two checks gains nothing (CWE-367). At most 32 KiB are read (CWE-400).
    """
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return "", "not a plain file (a link or a folder)"
        if info.st_size > MAX_NOTE_BYTES:
            return "", "larger than 32 KiB; split it"
        # O_NOFOLLOW does not exist on Windows. There only the first check protects.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return "", "not a plain file (a link or a folder)"
            data = f.read(MAX_NOTE_BYTES + 1)
    except OSError:
        return "", "cannot be read"
    if len(data) > MAX_NOTE_BYTES:
        return "", "larger than 32 KiB; split it"
    # Bytes that are not UTF-8 become a replacement sign, as in the app.
    return data.decode("utf-8", errors="replace"), ""


def terms(text: str) -> list:
    """The search words of a text: runs of letters and digits, 2 to 40 long, in small letters."""
    runs = "".join(c if c.isalnum() else " " for c in text).split(" ")
    return [t.lower() for t in runs if 2 <= len(t) <= 40]


def ranked(notes: list, query: str) -> list:
    """Sorts notes by how well they match a message: [(score, name, text)], best first, ties by name.

    A rare word counts more than a common one, repeats count less and less, and a word in the name or the title counts
    once more. MEMORY.md takes part in the counting but not in the result: it is sent with every message anyway.
    `notes` is a list of (name, cleaned text).
    """
    words = []
    for t in terms(query[:MAX_QUERY_CHARS]):
        if t not in STOP and t not in words and len(words) < MAX_QUERY_TERMS:
            words.append(t)
    docs = []
    for name, text in notes:
        head = set(terms(name[:-3])) | set(terms(title_of(name, text)))
        docs.append((name, text, head, Counter(terms(text) + sorted(head))))
    # SECURITY: every word is counted once, so 200 full notes are a matter of seconds, not of minutes (CWE-407).
    holders = {w: sum(1 for d in docs if d[3][w]) for w in words}
    out = []
    for name, text, head, found in docs:
        score = 0.0
        for w in words:
            count = found[w]
            if count:
                score += math.log(1 + len(docs) / holders[w]) * (count / (count + 1.5) + (1 if w in head else 0))
        if score > 0 and name != INDEX_NAME:
            out.append((score, name, text))
    return sorted(out, key=lambda r: (-r[0], r[1]))


def would_send(notes: list, query: str) -> list:
    """What the app adds to a message with its default limits: [(name, characters sent, whether it was cut)]."""
    out = []
    for name, text in notes:
        if name == INDEX_NAME:
            body = text.rstrip()
            out.append((name, min(len(body), INDEX_BUDGET), len(body) > INDEX_BUDGET))
    # The matching notes have a limit of their own, so a long MEMORY.md cannot push them out.
    left = RECALL_BUDGET
    for _, name, text in ranked(notes, query)[:MAX_RECALL_NOTES]:
        if left < MIN_RECALL_PIECE:
            break
        body = text.rstrip()
        out.append((name, min(len(body), left), len(body) > left))
        left -= min(len(body), left)
    return out


def printable(text: str) -> str:
    """Text from a file name or a note, safe to print: no control or direction signs (CWE-117, CWE-150)."""
    return clean(text.replace("\n", " ").encode("utf-8", "replace").decode("utf-8")).strip()[:80]


def check_folder(folder: str) -> tuple:
    """Checks every file of a folder and prints one line for each. Returns (good notes, number of problems)."""
    # SECURITY: the folder itself must not be a link, as in the app (CWE-59).
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise NotADirectoryError(folder)
    names = sorted(os.listdir(folder)[:MAX_SCAN], key=lambda n: (n != INDEX_NAME, n))
    notes, problems = [], 0
    for name in names:
        if not name.lower().endswith(".md"):
            print(f"ignored  {printable(name)}: not a note, the app does not look at it")
            continue
        text, why = "", ""
        if not name_ok(name):
            why = "the name must be 1 to 64 of a-z, 0-9, '-' and '_', then .md"
        if not why:
            text, why = read_note(os.path.join(folder, name))
        if not why:
            text, why = check_text(text)
        if not why and len(notes) == MAX_NOTES:
            why = "more than 200 notes"
        if why:
            problems += 1
            print(f"PROBLEM  {printable(name)}: {why}")
            continue
        notes.append((name, text))
        print(f"ok       {name}: {len(text.encode('utf-8'))} bytes, \"{printable(title_of(name, text))}\"")
        if name == INDEX_NAME and len(text.rstrip()) > INDEX_BUDGET:
            print(f"         only its first {INDEX_BUDGET} characters are sent to a model")
    return notes, problems


def store_name(repository: str) -> str:
    """The name of the folder in which the app keeps the notes of a repository: 16 signs of a SHA-256 value.

    It is made from the full path of the repository's own .git folder. So the same project in another place, or on
    another computer, has another name. Tried on Linux only; Windows writes full paths in another form.
    """
    git = os.path.join(os.path.realpath(repository), ".git")
    if not os.path.isdir(git) or os.path.islink(git):
        raise NotADirectoryError(git)
    return hashlib.sha256(os.path.realpath(git).encode("utf-8")).hexdigest()[:16]


def main() -> int:
    """Reads the command line and returns the exit code."""
    p = argparse.ArgumentParser(description="Checks repository notes for NEXUS P2P IDE. Reads only, writes nothing.")
    p.add_argument("folder", nargs="?", help="the folder that holds the notes")
    p.add_argument("--ask", metavar="MESSAGE", help="show which notes the app would add to this message")
    p.add_argument("--store-name", metavar="REPOSITORY", help="print the app's folder name for it (Linux)")
    a = p.parse_args()
    # A title may hold letters that the output cannot show, for example in a file on Windows. They are printed as codes
    # instead of ending the program with an error (CWE-755).
    sys.stdout.reconfigure(errors="backslashreplace")
    if bool(a.folder) == bool(a.store_name):
        p.error("give a folder with notes, or --store-name with a repository")
    try:
        if a.store_name:
            print(store_name(a.store_name))
            return 0
        notes, problems = check_folder(os.path.abspath(a.folder))
    except OSError:
        # A fixed message without a path from the system (CWE-209).
        if a.store_name:
            print("that is not the top folder of a Git repository", file=sys.stderr)
        else:
            print("that folder cannot be read (it must be a real folder, not a link)", file=sys.stderr)
        return 2
    print(f"notes that are fine: {len(notes)}, notes with a problem: {problems}")
    if a.ask is not None:
        print("\nWith this message the app would send:")
        for name, chars, was_cut in would_send(notes, a.ask):
            print(f"  {name}: {chars} characters{' (cut)' if was_cut else ''}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
