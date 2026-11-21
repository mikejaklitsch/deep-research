"""Turn the judge's spec gaps into extra recorder lines: kernels/spec_extra.tsv next to [data] kernels_status, read by
rec.spec(). Port of ~/ntw-ai-bridge/tools/spec_repair.py (T10b-3).

    lines = run(t, "80dd80", [recording_or_cases_dir...])     # writes the new lines, returns (addr, kind, path[, type])
    rk spec-repair ADDR DIR...                                 # prints the lines it added; none means nothing to repair

Missing reads become I lines (value at entry) and R lines (value after each callee); reads through a callee's return
become R lines; kernel writes the recording does not observe become O lines. Paths come from replay's suggest(), the
most common form across cases. replay runs in probe mode twice (REPLAY_PROBE=1: missing reads give 0; 2: made-up
pointers whose reads name the chain), so one pass lists the unrecorded reads on the path the kernel takes, deep
pointer chains included. A list walk found node by node is extended to the full depth at once (walks()). Missing reads
under one pointer also become a memory range (M line, rec.mem_ranges), so fields, arrays, strings and 8-byte loads near
them are recorded whole. Re-record ADDR after a repair.
"""
import os
import re
from pathlib import Path

from . import rec
from .replay import replay

HEADER = "# ADDR KIND PATH TYPE: recorder lines added from replay's spec gaps (tools/spec_repair.py)\n"


def walks(miss, known, maxd=10):
    """A linked-list walk shows up one node per repair round: a missing path that is a known one with one offset
    inserted (sp/fffffff0/4/8/0/8 next to sp/fffffff0/8/0/8, +4 the next link). Once seen, add every known path
    under that base with the link repeated up to the recorder's depth, so the whole list is recorded in one go."""
    split = lambda p: p.split("/")
    pool, links = set(miss) | set(known), set()
    for p in miss:
        ps = split(p)
        # the chain after the inserted offset (2 steps at least, so ecx/1d8/4 beside ecx/4 is not a list) must
        # match a known chain step for step: base/4/8, base/4/8/0 beside base/8, base/8/0
        for i in range(1, len(ps) - 2):
            if all("/".join(ps[:i] + ps[i + 1:k]) in pool for k in range(i + 2, len(ps) + 1)):
                links.add(("/".join(ps[:i]), ps[i]))
    out = []
    for base, s in links:
        for q in pool:
            if not q.startswith(base + "/"):
                continue
            rest = split(q[len(base) + 1:])
            while rest and rest[0] == s:
                rest = rest[1:]
            for j in range(maxd):
                v = "/".join([base] + [s] * j + rest)
                if v.count("/") > maxd:
                    break
                out.append(v)
    # trees (two links per node: 623bd0, 8144a0) made this combinatorial: the spec keeps the 256 shallowest per kind
    return [v for v in dict.fromkeys(out) if v not in pool][:256]


def runs(known, miss=None, span=0x80):
    """A table indexed per case shows up a few slots per recording (6a6400's counters a2/0/1f0/b64..bb8). When a
    parent has 3+ known dword children close together (gaps up to 0x20, span bytes wide), fill the dwords between."""
    kids = {}
    for p in known:
        par, _, o = p.rpartition("/")
        if par and all(c in "0123456789abcdef" for c in o):
            kids.setdefault(par, set()).add(int(o, 16))
    out = []
    for par, os_ in kids.items():
        os_, run = sorted(o for o in os_ if o % 4 == 0), []
        for o in os_ + [None]:      # clusters: neighbours at most 0x20 apart, at most span wide
            if run and (o is None or o - run[-1] > 0x20 or o - run[0] > span):
                # a table, not a struct: half its slots seen already, and a new miss in it this round
                if len(run) >= 3 and 2 * len(run) >= (run[-1] - run[0]) // 4 + 1 and (miss is None or par in miss):
                    out += [f"{par}/{v:x}" for v in range(run[0], run[-1] + 4, 4)]
                run = []
            if o is not None:
                run.append(o)
    return [p for p in out if p not in set(known)]


def _read_extra(xp):
    """(addr, kind, path, type) rows of a spec_extra file; a missing file has none."""
    if not xp.exists():
        return []
    return [tuple(q) for l in open(xp) if len(q := l.split()) == 4 and not l.startswith("#")]


def spec_file(t):
    """kernels/spec_extra.tsv beside the [data] kernels_status table (the file rec.spec_extra reads)."""
    st = t.data_path("kernels_status")
    return st.parent / "spec_extra.tsv"


def run(t, addr, dirs, xp=None):
    """Repair addr's spec gaps from the case folders dirs; appends the new lines to xp (default: spec_file(t)) and
    returns them as tuples (addr, kind, path) or (addr, "M", path, "off:len")."""
    addr = addr.lower().replace("0x", "").lstrip("0")
    xp = Path(xp) if xp else spec_file(t)
    dirs = [Path(d) for d in dirs]
    out = {"missing_paths": {}, "unobserved_writes": {}}
    saved = {k: os.environ.get(k) for k in ("REPLAY_LEAD", "REPLAY_PROBE")}
    os.environ["REPLAY_LEAD"] = "1"
    try:
        for mode in ("1", "2"):   # 1: missing reads give 0; 2: made-up pointers, so whole pointer chains show at once
            os.environ["REPLAY_PROBE"] = mode
            try:
                o = replay(t, addr, dirs, split="all", show=0)
            except SystemExit:   # no cases, or addr not registered: nothing to repair from this mode
                continue
            mp = o.get("missing_paths") or {}
            if mode == "2":      # a made-up pointer never ends a linked list, so drop list walks and very deep chains
                mp = {p: n for p, n in mp.items() if p.count("/") <= 4 and not re.search(r"(/[0-9a-f]+)\1\1", p)}
            out["missing_paths"].update(mp)
            if mode == "1":      # writes made from made-up values are not real
                out["unobserved_writes"].update(o.get("unobserved_writes") or {})
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    have4 = _read_extra(xp)
    have = {h[:3] for h in have4}
    new = []
    # replay names an address both ways when an entry pointer and a call result fit ("eax/0|ecx/2d4"): ask for both
    miss = [q for p in out["missing_paths"] if not p.startswith(("?", "call:")) for q in p.split("|")]
    for p in miss + walks(miss, [q for a, _, q in have if a == addr]):
        # eax paths and the function's own stack locals (sp/f...) mean nothing at entry: R lines only
        kinds = ("R",) if p.startswith(("eax", "sp/f")) else ("I", "R")
        new += [(addr, k, p) for k in kinds]
    for p in (q for p in out["unobserved_writes"] for q in p.split("|")):
        if not p.startswith(("?", "eax", "sp")):
            new += [(addr, "O", p), (addr, "R", p)]     # R too: a callee may be the one that writes it
    for k in ("I", "R", "O"):     # fill the gaps in indexed tables (runs())
        new += [(addr, k, p) for p in runs([q for a, kk, q in list(have) + new if a == addr and kk == k],
                                            {m.rpartition("/")[0] for m in miss})]
    for par, (o, ln) in rec.mem_ranges(miss, [(q, t_) for a, k, q, t_ in have4 if a == addr and k == "M"]).items():
        new.append((addr, "M", par, f"{o & 0xFFFFFFFF:x}:{ln:x}"))
    new = [n for n in dict.fromkeys(new) if n[:3] not in have or n[1] == "M"]
    if new:
        xp.parent.mkdir(parents=True, exist_ok=True)
        with open(xp, "a") as f:
            if not have:
                f.write(HEADER)
            f.writelines(f"{n[0]} {n[1]} {n[2]} {n[3] if n[1] == 'M' else 'i32'}\n" for n in new)
    return new


# ---------------------------------------------------------------------------------------------------------------- cli

def add_cli(sub):
    from .. import target as T

    def do_spec_repair(a):
        t = T.load(a.target)
        recs = t.data_path("recordings")
        dirs = [d for x in a.dirs for d in x.split(",") if d]
        dirs = [d if Path(d).exists() or not recs else str(recs / Path(d).name) for d in dirs]
        for n in run(t, a.addr, dirs):
            print(" ".join(str(x) for x in n))

    p = sub.add_parser("spec-repair", help="add recorder spec lines for the judge's missing reads and writes")
    p.add_argument("addr")
    p.add_argument("dirs", nargs="+", help="case folders (a name alone is looked up in [data] recordings)")
    p.set_defaults(func=do_spec_repair)
