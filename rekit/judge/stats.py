"""Stats and coverage reports (T10b-5): ports of ntw-ai-bridge tools/haiku_stats.py, covreport.py and covphase.py.

    rk -t ntw-1.3.0 stats covreport COV LAB [--from HH:MM:SS] [--to HH:MM:SS]
    rk -t ntw-1.3.0 stats haiku [--since-run N]
    rk -t ntw-1.3.0 stats covphase COV [--start HH:MM:SS] [--order HH:MM:SS] [--end HH:MM:SS]
    rk -t ntw-1.3.0 stats covtargets RUNS [N]

COV is a coverage lab file (runs/cov*_cov.txt), LAB its lab log (runs/cov*.out). Functions and known sources come
from the target file ([data] functions, notes, mention_files; [ghidra] out). The covreport file goes to the
target's work dir (work/<target>/coverage/), never into the bridge. covtargets reads RUNS/cov{1,2,3}_cov.txt and
RUNS/cov{1,2,3}.out; its marks and labels come from the target's navigator (rekit.nav.Index).
"""
import ast
import collections
import dataclasses
import glob
import os
import re
import sys
from collections import defaultdict

from .. import target as T
from ..nav import Index
from ..target import resolve

FUN_RX = re.compile(r"FUN_([0-9a-fA-F]{8})")
HEX_RX = re.compile(r"0x([0-9a-fA-F]{6,7})\b")
LAB_STAMP = re.compile(r"^\[(\d\d:\d\d:\d\d)\]", re.M)
LAB_BATCH = re.compile(r"^\[(\d\d:\d\d:\d\d)\] side \d batch", re.M)
KLOOP_LINE = re.compile(r"^\d\d:\d\d:\d\d ([0-9a-f]{5,8}): (\w+) (.*)$")


def secs(t):
    h, m, s = t.split(":")
    return int(h) * 3600 + int(m) * 60 + float(s)


def index(t, functions=None):
    """rekit.nav.Index over the target; `functions` overrides the [data] functions file (for frozen copies)."""
    if functions is not None:
        t = dataclasses.replace(t, data={**t.data, "functions": str(functions)})
    return Index(t)


def source_addrs(t):
    """Address literals in our sources (old covreport.known_set): notes *.md, [data] mention_files, and the Ghidra
    out names f_<addr>.c. covreport.py itself is skipped, as before."""
    files = []
    for n in t.notes_dirs():
        files += glob.glob(str(n / "*.md"))
    for g in t.data.get("mention_files", []):
        files += glob.glob(str(resolve(g)))
    addrs = set()
    for f in files:
        if f.endswith("covreport.py"):
            continue
        s = open(f, errors="ignore").read()
        addrs |= {int(x, 16) for x in FUN_RX.findall(s)}
        addrs |= {int(x, 16) for x in HEX_RX.findall(s)}
    out = t.gpath("out")
    for f in glob.glob(str(out / "f_*.c")) if out else ():
        m = re.search(r"f_(?:0x)?([0-9a-fA-F]+)", os.path.basename(f))
        if m:
            addrs.add(int(m.group(1), 16))
    return addrs


def known_entries(ix, addrs):
    """Function entries (ix.ent) that contain one of the addresses: the 'known to our notes' set."""
    known = set()
    for a in addrs:
        f = ix.func(a)
        if f in ix.size:
            known.add(f)
    return known


def covreport(ix, known, cov_name, cov_text, lab_text, t0=None, t1=None):
    """Old covreport.main on file contents. cov_name is the COV argument as typed (it heads the report).
    Returns (summary lines, report text, tag); the summary is what the old tool printed before its report line."""
    stamps = [secs(m) for m in LAB_STAMP.findall(lab_text)]
    batch = [secs(m) for m in LAB_BATCH.findall(lab_text)]
    if t0 is None:
        t0 = batch[0] if batch else stamps[0]
    if t1 is None:
        t1 = stamps[-1]
    win_t, hits = {}, defaultdict(set)          # window -> start time; function -> windows
    for line in cov_text.splitlines():
        p = line.split()
        if not p:
            continue
        if p[0] == "W":
            win_t[int(p[1])] = secs(p[2])
        elif p[0] == "H":
            hits[int(p[2], 16)].add(int(p[1]))
    span = {w for w in win_t if t0 <= win_t[w] <= t1}
    callers = ix.callers
    ran = {f for f, w in hits.items() if w & span}
    ran_k, ran_u = ran & known, ran - known
    near = sorted(((len(callers[f] & known), f) for f in ran_u if callers[f] & known), reverse=True)
    tag = os.path.basename(cov_name).split("_")[0]
    rep = [f"# {cov_name}: span {t0:.0f}-{t1:.0f} s, windows {min(span) if span else '-'}-{max(span) if span else '-'}",
           "# addr size known windows_hit_in_span/total_span known_callers name"]
    for f in sorted(ran, key=lambda f: (f in known, -len(hits[f] & span))):
        kc = ",".join(f"{c:x}" for c in sorted(callers[f] & known)[:6])
        rep.append(f"{f:08x} {ix.size.get(f, 0):6d} {'K' if f in known else 'U'} {len(hits[f] & span):3d}/{len(span)} "
                   f"{kc or '-'} {ix.name.get(f, '?')}")
    lines = [f"functions in the list {len(ix.ent)}; known to our notes {len(known)}",
             f"ran at all {len(hits)}; ran in the span {len(ran)} (known {len(ran_k)}, unknown {len(ran_u)})",
             f"unknown functions in the span called by known ones: {len(near)}"]
    for n, f in near[:40]:
        kc = " ".join(f"{c:x}" for c in sorted(callers[f] & known)[:4])
        lines.append(f"  {f:08x} size {ix.size.get(f, 0):5d} in {len(hits[f] & span):2d}/{len(span)} windows, "
                     f"{n} known callers: {kc}")
    return lines, "\n".join(rep) + "\n", tag


def run_stats(lines):
    """One kloop log's translation tally (old haiku_stats.run_stats). lines: the log's lines, with newlines."""
    n = collections.Counter()
    in_wave = False
    for l in lines:
        if "wave replies" in l:
            in_wave = True
            continue
        if "translate wave:" in l:
            in_wave = False
            continue
        m = KLOOP_LINE.match(l.rstrip("\n"))
        # waves (runs <= 16): judged lines between "wave replies" and the next wave; rolling (17+): "(translated)"
        if not m or not (in_wave or "(translated)" in l) or "(re-check)" in l:
            continue
        state, rest = m.group(2), m.group(3)
        n["tries"] += 1
        if state in ("accepted", "partial"):
            n["pass"] += 1
            continue
        d = re.search(r"\{[^}]*\}", rest)
        kinds = ast.literal_eval(d.group(0)) if d else {}
        if state == "held_fail":
            n["held_fail (overfit)"] += 1
        elif set(kinds) == {"missing_input"}:
            n["fail: data"] += 1
        elif "missing_call" in kinds and set(kinds) <= {"missing_input", "missing_call"}:
            n["fail: recorder (missing_call)"] += 1     # replay.py since 2026-11-09; older logs count these as data
        elif kinds:
            n["fail: logic (" + ",".join(sorted(k for k in kinds if k not in ("missing_input", "missing_call"))) + ")"] += 1
        else:
            n["fail: " + rest.split(";")[0][:30]] += 1
    return n


def run_no(path):
    return int(re.search(r"run(\d+)", os.path.basename(path)).group(1))


def haiku(paths, since=0):
    """Totals per recorder era over kloop log paths (old haiku_stats.main, minus the glob and the printing)."""
    tot = {"old": collections.Counter(), "new": collections.Counter()}
    for f in sorted(paths, key=run_no):
        k = run_no(f)
        if k < since:
            continue
        with open(f, errors="replace") as fh:
            n = run_stats(fh)
        if n["tries"]:
            tot["new" if k >= 14 else "old"].update(n)
    return tot


def haiku_lines(tot):
    out = []
    for era, n in tot.items():
        if not n["tries"]:
            out.append(f"{era}: no translations yet")
            continue
        out.append(f"{era} recorder ({'runs 14+' if era == 'new' else 'runs 1-13'}): {n['pass']}/{n['tries']} pass "
                   f"({100 * n['pass'] / n['tries']:.0f}%)")
        for k, v in sorted(n.items(), key=lambda kv: -kv[1]):
            if k not in ("tries", "pass"):
                out.append(f"   {k}: {v} ({100 * v / n['tries']:.0f}%)")
    return out


def covphase(ix, known, cov_text, start, order, end):
    """Old covphase.py for one lab: windows by phase, then the unknown callees ranked by phase. Returns lines."""
    win, hits = {}, defaultdict(set)
    for line in cov_text.splitlines():
        p = line.split()
        if not p:
            continue
        if p[0] == "W":
            win[int(p[1])] = secs(p[2])
        elif p[0] == "H":
            hits[int(p[2], 16)].add(int(p[1]))
    callers = ix.callers
    size = ix.size
    t_start, t_order, t_end = secs(start), secs(order), secs(end)
    pre = {w for w, t in win.items() if t < t_start - 2}                       # loading and deployment
    mel = {w for w, t in win.items() if t_start <= t and t + 5 <= t_order}     # melee, before the order
    post = {w for w, t in win.items() if t_order <= t and t <= t_end}           # after the order
    out = [f"windows pre {sorted(pre)} melee {sorted(mel)} post {sorted(post)}"]

    def show(title, fs):
        fs = sorted(fs, key=lambda f: -size.get(f, 0))
        out.append(f"\n{title}: {len(fs)}")
        for f in fs[:25]:
            kc = sorted(callers[f] & known)
            out.append(f"  {f:08x} size {size.get(f, 0):5d} callers {len(callers[f]):2d} (known {len(kc)}: "
                       f"{' '.join('%x' % k for k in kc[:3])}) pre {len(hits[f] & pre)} mel {len(hits[f] & mel)}/{len(mel)} "
                       f"post {len(hits[f] & post)}/{len(post)}")

    U = {f for f in hits if f not in known and size.get(f, 0) >= 80 and len(callers[f]) <= 6 and callers[f] & known
         and not (0xfe0000 <= f < 0x1300000)}
    show("unknown, specific, called by known code, ran in battle not in loading/deploy",
         {f for f in U if not hits[f] & pre and hits[f] & (mel | post)})
    show("  of which only after the withdraw order", {f for f in U if not hits[f] & (pre | mel) and hits[f] & post})
    show("  of which melee only (stopped after the order)",
         {f for f in U if not hits[f] & pre and hits[f] & mel and not hits[f] & post - {min(post)}})
    lib = ix.is_lib
    B = {f for f in hits if hits[f] & (mel | post)}
    Bo = {f for f in B if not hits[f] & pre}
    out.append(f"\nran in battle: {len(B)} known {len(B & known)} | battle-only (not in loading/deploy): {len(Bo)} "
               f"known {len(Bo & known)}")
    out.append(f"battle-only unknown, not Lua/CRT: {len({f for f in Bo - known if not lib(f)})}")
    U2 = {f for f in Bo - known if not lib(f) and size.get(f, 0) >= 150 and len(callers[f]) <= 20}
    show("battle-only unknown >=150 bytes, <=20 callers (any caller)", U2)
    show("ran in deploy AND battle, unknown, >=300 bytes, <=3 callers, known caller",
         {f for f in B - known - Bo if not lib(f) and size.get(f, 0) >= 300 and len(callers[f]) <= 3 and callers[f] & known})
    return out


def covtargets(ix, labs, top=35):
    """Old covtargets.main on file contents. labs: [(tag, cov_text, lab_text)] in order. Returns the printed lines:
    the top rows, then the candidate count."""
    battle, pre, nwin = defaultdict(int), set(), defaultdict(int)
    for _, cov_text, lab_text in labs:
        t0 = secs(LAB_BATCH.search(lab_text).group(1))
        wt, hits = {}, defaultdict(set)
        for line in cov_text.splitlines():
            q = line.split()
            if not q:
                continue
            if q[0] == "W":
                wt[int(q[1])] = secs(q[2])
            elif q[0] == "H":
                hits[int(q[2], 16)].add(int(q[1]))
        for f, ws in hits.items():
            b = [w for w in ws if wt[w] >= t0]
            if b:
                battle[f] += 1
                nwin[f] += len(b)
            if len(b) < len(ws):
                pre.add(f)
    rows = []
    for f in battle:
        m = ix.mark(f)
        if m not in ("U", "D") or ix.size.get(f, 0) < 150:
            continue
        kc = [c for c in ix.callers.get(f, []) if ix.mark(c) == "K"]
        if not kc:
            continue
        only = f not in pre
        score = len(kc) * (2 if only else 1) * min(ix.size[f], 3000) ** 0.5
        rows.append((score, f, m, ix.size[f], only, battle[f], nwin[f], kc))
    rows.sort(reverse=True)
    out = []
    for _, f, m, sz, only, nl, nw, kc in rows[:top]:
        out.append(f"{f:08x} {m} {sz:5d} {'BATTLE-ONLY' if only else 'also-load  '} labs={nl} win={nw:3d} known callers: " +
                   "; ".join(f"{c:x} {ix.label(c, 34)}" for c in kc[:2]))
    out.append(f"{len(rows)} candidates")
    return out


def cmd_covreport(a):
    t = T.load(a.target)
    ix = index(t)
    known = known_entries(ix, source_addrs(t))
    with open(a.cov) as fh:
        cov_text = fh.read()
    with open(a.lab) as fh:
        lab_text = fh.read()
    t0 = secs(a.frm) if a.frm else None
    t1 = secs(a.to) if a.to else None
    lines, rep, tag = covreport(ix, known, a.cov, cov_text, lab_text, t0, t1)
    d = t.work_dir() / "coverage"
    d.mkdir(parents=True, exist_ok=True)
    out = d / f"{tag}_report.txt"
    out.write_text(rep, encoding="utf-8")
    for line in lines:
        print(line)
    print("report:", out)


def cmd_haiku(a):
    t = T.load(a.target)
    paths = glob.glob(str(resolve(t.data["kloop_logs"])))
    for line in haiku_lines(haiku(paths, a.since_run)):
        print(line)


def cmd_covphase(a):
    t = T.load(a.target)
    ix = index(t)
    known = known_entries(ix, source_addrs(t))
    with open(a.cov) as fh:
        cov_text = fh.read()
    for line in covphase(ix, known, cov_text, a.start, a.order, a.end):
        print(line)


def cmd_covtargets(a):
    t = T.load(a.target)
    ix = index(t)
    labs = []
    for tag in ("cov1", "cov2", "cov3"):
        with open(os.path.join(a.runs, f"{tag}_cov.txt")) as fh:
            cov_text = fh.read()
        with open(os.path.join(a.runs, f"{tag}.out")) as fh:
            labs.append((tag, cov_text, fh.read()))
    for line in covtargets(ix, labs, a.n):
        print(line)


def add_cli(sub):
    p = sub.add_parser("stats", help="stats and coverage reports: covreport, haiku, covphase, covtargets")
    s = p.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("covreport", help="which functions ran in a lab's span, and which our notes never mention")
    c.add_argument("cov")
    c.add_argument("lab")
    c.add_argument("--from", dest="frm", metavar="HH:MM:SS")
    c.add_argument("--to", metavar="HH:MM:SS")
    c.set_defaults(func=cmd_covreport)
    h = s.add_parser("haiku", help="Haiku translation success rates from kloop logs")
    h.add_argument("--since-run", type=int, default=0, dest="since_run")
    h.set_defaults(func=cmd_haiku)
    v = s.add_parser("covphase", help="coverage by phase for one lab (battle, order, end)")
    v.add_argument("cov")
    v.add_argument("--start", default="14:20:49", help="battle start (lab cov1)")
    v.add_argument("--order", default="14:21:19", help="withdraw order")
    v.add_argument("--end", default="14:22:24")
    v.set_defaults(func=cmd_covphase)
    k = s.add_parser("covtargets", help="unread functions that ran in the cov1-3 battles, ranked by known callers")
    k.add_argument("runs", help="runs dir holding cov1-3_cov.txt and cov1-3.out")
    k.add_argument("n", type=int, nargs="?", default=35)
    k.set_defaults(func=cmd_covtargets)
