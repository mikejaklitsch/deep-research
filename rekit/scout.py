"""Scout labels: save haiku-scout reply lines as unverified '?' labels (ports ntw-ai-bridge tools/scout_save.py and
tools/scout_labels.py, T7e).

    rk [-t TARGET] scout save TAG [--out FILE] < replies     ADDR | role | H/M/L | evidence, one per line
    rk [-t TARGET] scout labels FILE...                       same lines; deep/ADDR.txt uses its first line, tag deep

save appends each line to the target's [data] scouts file, else <root>/re/coverage/scouts_wide.md (or to --out FILE,
lines only, no labels) and labels every address that has no curated label yet. labels skips addresses nav marks K (described) and labels the rest.
"""
import re
import sys

from . import nav
from . import target as T

ADDR_RX = re.compile(r"(0x)?[0-9a-fA-F]{5,16}")   # 5..8 digits (x86 NTW) up to 16 (x64 EU5: 9 digits)


def _fields(line):
    return [x.strip() for x in line.split("|")]


def _curated(ix, a):
    return a in ix.labels and not ix.labels[a].startswith("?")


def _notes_path(t):
    """The reply file: [data] scouts, else <root>/re/coverage/scouts_wide.md (NTW)."""
    p = t.data_path("scouts")
    if p is None:
        root = t.data_path("root")
        if root is None:
            raise SystemExit(f"{t.name}: no [data] scouts or root path in {t.file}; add scouts = \"...\" or pass --out")
        p = root / "re/coverage/scouts_wide.md"
    return p


def save(t, replies, tag, out=None):
    """Append reply lines to the notes file (or to out, lines only) and label each address without a curated label.
    replies is an iterable of lines. Returns the summary line."""
    ix = nav.Index(t)
    notes = open(out or _notes_path(t), "a")
    n = 0
    try:
        for line in replies:
            p = _fields(line)
            if len(p) < 3:
                continue
            try:
                a = int(p[0].replace("0x", ""), 16)
            except ValueError:
                continue
            notes.write(f"- {a:x} ({tag}, {p[2]}): {p[1]}" + (f"; {p[3]}" if len(p) > 3 else "") + "\n")
            if out or _curated(ix, a):
                continue
            nav.set_label(ix, a, f"? {p[1]} ({tag} {p[2]})")
            n += 1
    finally:
        notes.close()
    return f"{n} labels saved"


def labels(t, files):
    """Label the reply lines in files (tag h55, or deep for a file under a deep/ folder: first line only).
    Addresses nav marks K are skipped. Returns the summary line with confidence counts."""
    ix = nav.Index(t)
    n, conf = 0, {}
    for f in files:
        deep = "/deep/" in f
        lines = open(f).readlines()[:1] if deep else open(f)
        for l in lines:
            p = _fields(l)
            if len(p) < 3 or not ADDR_RX.fullmatch(p[0]):
                continue
            a = int(p[0], 16)
            if ix.mark(a) == "K":
                continue
            c = p[2][:1]
            conf[c] = conf.get(c, 0) + 1
            nav.set_label(ix, a, f"? {p[1]} ({'deep' if deep else 'h55'} {c})")
            n += 1
    return f"{n} saved {conf}"


def cmd_save(a):
    print(save(T.load(a.target), sys.stdin, a.tag, a.out))


def cmd_labels(a):
    print(labels(T.load(a.target), a.files))


def add_cli(sub):
    p = sub.add_parser("scout", help="scout labels: save scout reply lines as '?' labels and notes (save, labels)")
    s = p.add_subparsers(dest="cmd", required=True)
    v = s.add_parser("save", help="reply lines on stdin: append to scouts_wide.md and label (--out FILE: lines only)")
    v.add_argument("tag")
    v.add_argument("--out", help="write the lines to FILE instead, no labels")
    v.set_defaults(func=cmd_save)
    b = s.add_parser("labels", help="label reply files (a deep/ file: first line only, tag deep)")
    b.add_argument("files", nargs="+")
    b.set_defaults(func=cmd_labels)
