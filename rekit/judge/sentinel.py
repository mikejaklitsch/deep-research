"""Sentinel traps (DLL v7f, hooks_rec.c S lines): one-shot traps on the blocks partial functions never ran.

A partial kernel passes every recorded case, but some of its blocks never ran in a recorded call. Every battle can
trap those blocks at no cost until one fires; a hit tells kloop which battle seed reaches that branch, so the
function rides its next revisit on that seed. Port of ~/ntw-ai-bridge/tools/sentinel.py (T10b-3).

    unrun(fn, dirs, unreach)   blocks in fn's recorded specs that no recorded case ran, minus kernels/unreachable.tsv
    build(funcs, skip, out, unreach)   writes "S <block> <fn>" lines for funcs' unrun blocks (not for functions in
                               skip); funcs: {fn: [recording Path]}; returns the count
    hits(rec_dir)              [(fn, block, ms since arming)] from rec_dir/ai_sentinel.txt and rec_dir/sentinels.txt
    rk sentinel FN REC[,REC...]   prints FN's unrun blocks

UNVERIFIED: how often a seed that hit a branch once hits it again in a recorded call (games are not deterministic).
"""
from pathlib import Path

from .rec import read_spec
from .replay import load_cases
from .seen import recording_dirs


def unreachable(path):
    """Set of (fn, block) the lead proved unreachable (kernels/unreachable.tsv: addr TAB block TAB why)."""
    out = set()
    if Path(path).exists():
        for l in open(path):
            p = l.split()
            if len(p) >= 2 and not l.startswith("#"):
                out.add((p[0].lower().lstrip("0"), p[1].lower().lstrip("0")))
    return out


def unrun(fn, dirs, unreach):
    """Blocks in fn's recorded specs (B lines) that no recorded case ran."""
    fn = fn.lower().lstrip("0")
    blocks, ran = set(), set()
    for d in dirs:
        sp = Path(d) / "spec.txt"
        if sp.exists():
            for f in read_spec(sp):
                if f["addr"] == fn:
                    blocks.update(f["blocks"])
        for c in load_cases(fn, [Path(d)]):
            ran.update(b.lower().lstrip("0") for b in c.get("blocks") or [])
    return sorted(b for b in blocks - ran if (fn, b) not in unreach)


def build(funcs, skip, out, unreach):
    """funcs: {fn: [recording Path]}. Writes S lines to out; returns how many."""
    n, seen = 0, set()
    with open(out, "w") as f:
        for fn, dirs in funcs.items():
            if fn in skip or not dirs:
                continue
            for b in unrun(fn, dirs, unreach):
                if b not in seen:
                    seen.add(b)
                    f.write(f"S {b} {fn}\n")
                    n += 1
    return n


def hits(rec_dir):
    d = Path(rec_dir)
    if not (d / "ai_sentinel.txt").exists() or not (d / "sentinels.txt").exists():
        return []
    owner = {}
    for l in open(d / "sentinels.txt"):
        p = l.split()
        if len(p) >= 3 and p[0] == "S":
            owner[p[1].lower().lstrip("0")] = p[2]
    out = []
    for l in open(d / "ai_sentinel.txt"):
        p = l.split()
        if len(p) >= 2:
            b = p[0].lower().lstrip("0")
            if b in owner:
                out.append((owner[b], b, int(p[1])))
    return out


def text(t, fn, rec):
    """FN's unrun blocks as the CLI prints them (one line)."""
    un = unreachable(t.data_path("kernels_dir") / "unreachable.tsv")
    return " ".join(unrun(fn, recording_dirs(t, rec), un)) + "\n"


def add_cli(sub):
    from .. import target as T

    def do_sentinel(a):
        print(text(T.load(a.target), a.fn, a.rec), end="")

    c = sub.add_parser("sentinel", help="blocks no recorded case of a function ran (sentinel trap candidates)")
    c.add_argument("fn")
    c.add_argument("rec", help="recording folder(s), comma-separated")
    c.set_defaults(func=do_sentinel)
