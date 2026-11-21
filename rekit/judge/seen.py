"""Values a recorded input path took across a function's cases (what the labs reached). Port of
~/ntw-ai-bridge/tools/seen.py (T10b-3).

    text(t, addr, rec, paths=())     the report as one string (what the CLI prints)
    rk seen ADDR REC[,REC...] [PATH ...]

With no PATH, lists the entry paths with how many distinct values each took (few distinct = a likely gate).
With PATHs, prints each one's value counts (hex, top 12), so a branch condition can be checked against them.
REC is a recording folder: a path that exists, else a name under [data] recordings (rk replay does the same).
"""
import collections
from pathlib import Path

from .replay import load_cases


def recording_dirs(t, rec):
    """'a,b' -> [Path]: each name is a folder that exists, else a folder under the target's recordings."""
    recs = t.data_path("recordings")
    out = []
    for d in rec.split(","):
        if d:
            out.append(Path(d) if Path(d).exists() or not recs else recs / Path(d).name)
    return out


def tally(addr, dirs):
    """(case count, {path: Counter of u32 values or None}) over the cases of addr in each recording folder."""
    vals, n = collections.defaultdict(collections.Counter), 0
    for c in load_cases(addr, dirs):
        n += 1
        for p, v in (c.get("in") or {}).items():
            vals[p][v] += 1
        for k, a in enumerate(c.get("args") or []):
            vals[f"arg{k}"][a] += 1
    return n, vals


def _values(cnt, top):
    return ", ".join(f"{'?' if v is None else hex(v)}:{k}" for v, k in cnt.most_common(top))


def text(t, addr, rec, paths=()):
    addr = addr.lower().lstrip("0")
    n, vals = tally(addr, recording_dirs(t, rec))
    lines = [f"{addr}: {n} cases"]
    if not paths:
        for p, cnt in sorted(vals.items(), key=lambda kv: (len(kv[1]), kv[0])):
            lines.append(f"  {p:28} {len(cnt):5} distinct   {_values(cnt, 3)}")
    for p in paths:
        cnt = vals.get(p)
        lines.append(f"  {p}: {_values(cnt, 12)}" if cnt else f"  {p}: not recorded")
    return "\n".join(lines) + "\n"


def add_cli(sub):
    from .. import target as T

    def do_seen(a):
        print(text(T.load(a.target), a.addr, a.rec, a.paths), end="")

    c = sub.add_parser("seen", help="values each recorded input path took across a function's cases")
    c.add_argument("addr")
    c.add_argument("rec", help="recording folder(s), comma-separated")
    c.add_argument("paths", nargs="*")
    c.set_defaults(func=do_seen)
