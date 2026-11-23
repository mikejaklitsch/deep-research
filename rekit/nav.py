"""Navigator: fast lookups over one target's functions for RE sessions and scout agents (ntw_nav, made target-generic).

    rk -t ntw-1.3.0 nav card 0x64f790        known | card | show [--full|--raw|--part N] | search | tree [--depth N]
                                              | callers | refs | unread | label | wave-known TASKS OUT | decomp

Index API (T7b tree/callers/refs, T7c known guard and T7d EU5 card build on it):

    ix = Index(t)               # t = rekit.target.load(...); every path comes from the target file
    ix.ent, ix.size[a], ix.name[a]   sorted entries; size in bytes; Ghidra name
    ix.calls[a] / ix.callers[a]      callee list / caller set (x86: Ghidra export; x64: <ghidra out>/calls.tsv, the
                                     FUN_ names in each decompile, and every direct E8/E9 call from one sweep of the
                                     exe, cached in work/<target>/calls_e8_<md5>.npz and loaded on first use)
    ix.func(va)                 entry of the function containing va (va itself when unknown)
    ix.labels[a]                label text (rekit.symbols, old two-column form kept); ix.symbols is the table
    ix.mentions()[a]            [(rank, short file, line no, text)] from the notes dirs and [data] mention_files
    ix.mark(a)                  L library, K described, S scout read only, D decompiled only, U untouched
    ix.label(a, width), ix.known(a), ix.cov(a), ix.code(a), ix.files[a], ix.is_lib(a)
    known(ix, query) -> [(source, line no, text)];  known_block(ix, a);  addrs_in(ix, text)

Target [data] keys read (all optional except functions on x86): functions, labels, symbols, notes, notes_order,
root (display root for short paths), mention_files (globs), mention_skip, coverage_runs (glob), cards (glob),
labs (dir), kernels_status, kernels_src, lib_ranges, addr_range. [ghidra] out and typed_out hold decompiles.
Marks: labels starting '?' are unverified scout reads; '~' marks a raw snippet from the notes, not a definition.
"""
import argparse
import bisect
import glob
import os
import re
import subprocess
import sys
from collections import defaultdict

from . import symbols as S
from .target import resolve


def call_graph_cache(t):
    """(src, dst) arrays of the target's direct call graph (rekit.scan.call_graph), cached in
    work/<target>/calls_e8_<md5>.npz. The first call sweeps the exe (about 45 s on eu5.exe); later calls load it."""
    import numpy as np
    from .pe import for_target as pe_for
    md5 = t.md5 or pe_for(t).md5
    f = t.work_dir() / f"calls_e8_{md5}.npz"
    if f.exists():
        z = np.load(f)
        return z["src"], z["dst"]
    from .scan import call_graph
    print(f"nav: building the call graph cache {f.name} (once per exe)", file=sys.stderr, flush=True)
    src, dst = call_graph(pe_for(t))
    tmp = f.with_name(f.name + f".{os.getpid()}.tmp.npz")
    np.savez(tmp, src=src, dst=dst)
    os.replace(tmp, f)
    return src, dst


class _LazyGraph:
    """The cached call graph, loaded on first use, with one sorted view per direction."""
    def __init__(self, t):
        self.t, self.views = t, None

    def view(self, by):
        if self.views is None:
            import numpy as np
            src, dst = call_graph_cache(self.t)
            o = np.argsort(dst, kind="stable")
            self.views = {"src": (src, dst), "dst": (dst[o], src[o])}
        return self.views[by]


class _Edges:
    """a -> callees (list) or callers (set): the decompile-derived dict plus the E8 graph, read on demand."""
    def __init__(self, base, graph, by, kind):
        self.base, self.graph, self.by, self.kind = base, graph, by, kind

    def _graph(self, a):
        import numpy as np
        keys, vals = self.graph.view(self.by)
        i, j = np.searchsorted(keys, a, side="left"), np.searchsorted(keys, a, side="right")
        return vals[i:j].tolist()

    def get(self, a, default=None):
        own, more = self.base.get(a), self._graph(a)
        if own is None and not more:
            return default
        if self.kind is set:
            return set(own or ()) | set(more)
        out = list(own or [])
        out += [c for c in more if c not in out]
        return out

    def __getitem__(self, a):
        return self.get(a, self.kind())

    def __contains__(self, a):
        return self.get(a) is not None

    def keys(self):
        keys, _ = self.graph.view(self.by)
        return set(self.base) | set(keys.tolist())

    def __iter__(self):
        return iter(self.keys())

    def items(self):
        return ((a, self[a]) for a in self.keys())


class Index:
    raw = False

    def __init__(self, t, blind=None):
        self.t = t
        self.blind = bool(os.environ.get("NTW_NAV_BLIND")) if blind is None else blind
        d = t.data
        self.root = str(t.data_path("root") or "")
        self.notes = [str(p) for p in t.notes_dirs()]
        self.out = str(t.gpath("out") or "")
        self.typed = str(t.gpath("typed_out") or "")
        self.lib_ranges = [tuple(r) for r in d.get("lib_ranges", [])]
        lo, hi = d.get("addr_range", [0, 0]) or [0, 0]
        if not hi:
            from .pe import for_target as pe_for
            pe = pe_for(t)
            lo, hi = pe.base + 0x1000, pe.base + t.module_size
        self.lo, self.hi = lo, hi
        self.hexw = len(f"{hi - 1:x}")
        self.ent, self.size, self.name, self.calls = [], {}, {}, {}
        funcs = t.data_path("functions")
        if funcs and funcs.exists():
            for line in open(funcs):
                p = line.split()
                a = int(p[0], 16)
                self.ent.append(a)
                self.size[a], self.name[a] = int(p[1]), p[2]
                self.calls[a] = [int(x, 16) for x in p[4:] if ":" not in x]
        else:                                           # x64: .pdata functions, calls from decompile call lists
            from .pe import for_target as pe_for
            for b, e in pe_for(t).functions():
                if b not in self.size:
                    self.ent.append(b)
                    self.size[b], self.name[b] = e - b, f"FUN_{b:x}"
        self.ent.sort()
        self.files = {}
        for f in glob.glob(self.out + "/f_*.c") if self.out else ():
            try:
                self.files.setdefault(int(os.path.basename(f)[2:-2], 16), f)
            except ValueError:
                pass
        if not funcs or not funcs.exists():
            self._x64_calls()
        self.callers = defaultdict(set)
        for f, cs in self.calls.items():
            for c in cs:
                self.callers[c].add(f)
        if not funcs or not funcs.exists():             # x64: add every direct call from the cached E8 sweep
            graph = _LazyGraph(t)
            self.calls = _Edges(self.calls, graph, by="src", kind=list)
            self.callers = _Edges(self.callers, graph, by="dst", kind=set)
        self.symbols = S.for_target(t)
        self.labels = {a: s.text for a, s in self.symbols.by_addr.items()
                       if not (self.blind and s.text.startswith("?"))}
        self._mentions = None

    def _x64_calls(self):
        from .annotate import Annotator
        calls = defaultdict(list)
        tsv = os.path.join(self.out, "calls.tsv")
        if os.path.exists(tsv):
            for line in open(tsv):
                p = line.split()
                if len(p) == 2:
                    calls[int(p[0], 16)].append(int(p[1], 16))
        for a, f in self.files.items():
            for c in Annotator.callee_list(open(f, errors="ignore").read(), exclude=(a,)):
                if c not in calls[a]:
                    calls[a].append(c)
        self.calls.update(calls)

    def is_lib(self, a):
        return any(lo <= a < hi for lo, hi in self.lib_ranges)

    def func(self, a):
        """Entry of the function containing address a (or a itself when unknown)."""
        i = bisect.bisect_right(self.ent, a) - 1
        if i >= 0 and a < self.ent[i] + max(self.size[self.ent[i]], 1):
            return self.ent[i]
        return a

    def short(self, f):
        for n in self.notes:
            if f.startswith(n):
                return os.path.relpath(f, n)
        return os.path.relpath(f, self.root) if self.root else f

    def mentions(self):
        """function entry -> [(rank, file, line no, text)] from the notes dirs and the [data] mention_files."""
        if self._mentions is not None:
            return self._mentions
        order = self.t.data.get("notes_order", [])
        m = defaultdict(list)
        files = []
        for n in self.notes:
            files += sorted(glob.glob(n + "/*.md"), key=lambda f: (
                order.index(os.path.basename(f)[:-3]) if os.path.basename(f)[:-3] in order else 99, f))
        for g in self.t.data.get("mention_files", []):
            files += sorted(glob.glob(str(resolve(g))))
        skip = tuple(self.t.data.get("mention_skip", []))
        w = self.hexw
        rx = re.compile(r"(?:FUN_00|FUN_0|FUN_|0x)([0-9a-fA-F]{%d,%d})\b" % (w - 1, w))
        for rank, f in enumerate(files):
            if (skip and f.endswith(skip)) or (self.blind and f.endswith("todo.md")):
                continue
            short = self.short(f)
            for n, line in enumerate(open(f, errors="ignore"), 1):
                for fa in {self.func(int(x, 16)) for x in rx.findall(line) if self.lo <= int(x, 16) < self.hi}:
                    m[fa].append((rank, short, n, line.strip()))
        self._mentions = m
        return m

    def known(self, a):
        """Described (mark K)."""
        return self.mark(a) == "K"

    def label(self, a, width=48):
        if a in self.labels:
            return self.labels[a][:width]
        ms = self.mentions().get(a)
        if not ms:
            return ""
        h = f"{a:x}"
        best = None
        for _, f, n, text in ms[:40]:                 # prefer a line where words describe the address
            i = text.lower().find(h)
            after = re.sub(r"^[\s\)\]:,;=>-]+", "", text[i + len(h):] if i >= 0 else "")
            after = re.sub(r"^\([^)]{0,12}\)[\s.:,;-]*", "", after)       # drop short argument lists like (a, b)
            m = re.match(r"(?:\(|is |= |: )?\s*((?:the |a |an )?[a-zA-Z][a-zA-Z0-9 ,'/+-]{8,})", after)
            if m:
                best = (m.group(1), f)
                break
            if best is None and after:
                best = (after, f)
        if best is None:
            _, f, n, _ = ms[0]
            return f"[{f}:{n}]"
        return "~" + best[0][:width - 13].rstrip(" ,") + f" [{best[1].split('/')[-1][:10]}]"

    def mark(self, a):
        """L library, K described, S scout read only (unverified), D decompiled only, U untouched."""
        if self.is_lib(a):
            return "L"
        if any(f not in ("todo.md",) for _, f, _, _ in self.mentions().get(a, ())) or \
                (a in self.labels and not self.labels[a].startswith("?")):
            return "K"
        return "S" if a in self.labels else ("D" if a in self.files else "U")

    def cov(self, a):
        out = []
        g = self.t.data.get("coverage_runs")
        for f in sorted(glob.glob(str(resolve(g)))) if g else ():
            tag = os.path.basename(f)[:-len("_cov.txt")]
            ws, last = [], 0
            pat = f" {a:x}\n"
            for line in open(f):
                if line.startswith("W "):
                    last = int(line.split()[1])
                elif line.endswith(pat) and line.startswith("H "):
                    ws.append(int(line.split()[1]))
            out.append(f"{tag}: " + (_ranges(ws) + f" of 0-{last}" if ws else "not run"))
        return "; ".join(out)

    def code(self, a):
        t = os.path.join(self.typed, f"f_{a:x}.c") if self.typed else ""
        if not self.raw and t and os.path.exists(t):
            return "/* typed view (struct/field names UNVERIFIED, re/fields/); --raw for plain Ghidra */\n" + \
                open(t, errors="ignore").read()
        f = self.files.get(a)
        return open(f, errors="ignore").read() if f else None


def _ranges(ws):
    ws = sorted(set(ws))
    out, s = [], ws[0]
    for p, q in zip(ws, ws[1:] + [None]):
        if q != p + 1:
            out.append(f"{s}" if s == p else f"{s}-{p}")
            s = q
    return ",".join(out)


def parse_addr(s):
    s = s.strip().lower().replace("fun_", "").replace("0x", "")
    return int(s, 16)


def fields(code):
    """(base, offset) -> {'r', 'w'} for *(type *)(base + 0xNN) and base[0xNN] accesses; w = left of an assignment."""
    acc = defaultdict(set)
    rx = re.compile(r"\*\([\w ]+\*\)\((\w+) \+ (0x[0-9a-f]+|\d+)\)|\b(\w+)\[(0x[0-9a-f]+|\d+)\]")
    for line in code.splitlines():
        eq = re.search(r"(?<![=!<>+\-*/|&^])=(?!=)", line)
        cut = eq.start() if eq else -1
        for m in rx.finditer(line):
            base, off = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if base.startswith(("local_", "auStack", "uStack", "fStack", "iStack", "pcVar", "abStack")):
                continue
            key = (base, int(off, 0) if m.group(1) else f"[{off}]")
            acc[key].add("w" if m.start() < cut else "r")
    return acc


def card(ix, a, notes=4):
    a = ix.func(a)
    code = ix.code(a)
    L = [f"== {a:08x} {ix.name.get(a, '?')} size {ix.size.get(a, 0)} [{ix.mark(a)}] {ix.label(a, 90)}"]
    cs = sorted(set(ix.calls.get(a, [])))
    cl = sorted(ix.callers.get(a, []))
    L.append("callers: " + (", ".join(f"{c:x}{'' if ix.known(c) else '(U)'}" for c in cl[:10]) +
                            (f" +{len(cl) - 10}" if len(cl) > 10 else "") if cl else "none (vtable / pointer)"))
    if cs:
        L.append("calls:")
        for c in cs[:16]:
            L.append(f"  {c:08x} {ix.mark(c)} {ix.size.get(c, 0):5d} {ix.label(c)}")
        if len(cs) > 16:
            L.append(f"  ... +{len(cs) - 16} more")
    L.append("coverage: " + ix.cov(a))
    ms = ix.mentions().get(a, [])
    if ms:
        L.append(f"notes ({len(ms)} mentions):")
        for _, f, n, text in ms[:notes]:
            L.append(f"  {f}:{n}: {text[:150]}")
    if code is None:
        L.append("decompiled: no (rk nav decomp ADDR)")
        return "\n".join(L)
    floats = sorted(set(re.findall(r"(?<![\w.])-?\d+\.\d+(?:e-?\d+)?", code)), key=lambda x: float(x))
    if floats:
        L.append("floats: " + " ".join(floats[:24]))
    acc = fields(code)
    by = defaultdict(list)
    for (base, off), rw in sorted(acc.items(), key=lambda kv: (kv[0][0], str(kv[0][1]).zfill(8))):
        by[base].append(f"{off:x}" if isinstance(off, int) else off)
        by[base][-1] += "w" if "w" in rw else ""
    for base, offs in sorted(by.items(), key=lambda kv: -len(kv[1]))[:6]:
        L.append(f"fields {base}: " + " ".join(offs[:30]) + (f" +{len(offs) - 30}" if len(offs) > 30 else ""))
    g = sorted(set(re.findall(r"\bDAT_([0-9a-f]{8,9})", code)))
    if g:
        L.append("globals: " + " ".join(g[:16]))
    st = re.findall(r'"([^"\n]{2,60})"', code)
    if st:
        L.append("strings: " + " | ".join(dict.fromkeys(st))[:300])
    vt = sorted(set(re.findall(r"PTR_\w+|&?\b(?:0x13[0-9a-f]{5})\b", code)))
    if vt:
        L.append("tables: " + " ".join(vt[:10]))
    return "\n".join(L)


DECL = re.compile(r"^\s*(undefined|float|int|uint|char|short|bool|byte|ushort|code|longlong|ulonglong|double)\w*\s+\**\w+(\s*\[\w+\])?;")


def split_parts(lines, target=100):
    """Cut a function body into parts of about `target` lines, only where a statement ends. Prefers top-level
    statement ends; allows deeper cuts as a part grows. Returns [(start, end, enclosing opener lines)]."""
    depth, stack, ends = 0, [], []          # ends: (line index, depth after the line, openers still open)
    for i, l in enumerate(lines):
        s = re.sub(r'"(\\.|[^"])*"', '""', l)
        for ch in s:
            if ch == "{":
                opener = l if l.strip() != "{" else (lines[i - 1] if i else l)
                stack.append(opener.strip())
                depth += 1
            elif ch == "}":
                depth -= 1
                stack.pop() if stack else None
        if s.rstrip().endswith((";", "}", "{")) or s.strip().startswith("LAB_"):
            ends.append((i, depth, list(stack)))
    body0 = next((i for i, l in enumerate(lines) if l.strip() == "{"), 0) + 1
    while body0 < len(lines) and (DECL.match(lines[body0]) or not lines[body0].strip()):
        body0 += 1
    parts, start, ctx = [], body0, []
    for i, d, st in ends:
        if i < start:
            continue
        n = i - start + 1
        if (n >= target and d <= 1) or (n >= target * 1.6 and d <= 2) or (n >= target * 2.2 and d <= 3) or \
                n >= target * 2.8:
            parts.append((start, i + 1, ctx))
            start, ctx = i + 1, st[1:]
    if start < len(lines):
        if parts and len(lines) - start < target * 0.3:
            s0, _, c0 = parts.pop()
            parts.append((s0, len(lines), c0))
        else:
            parts.append((start, len(lines), ctx))
    return parts


def show_part(a, lines, part):
    parts = split_parts(lines)
    if not 1 <= part <= len(parts):
        return f"{a:x}: {len(parts)} parts (use --part 1..{len(parts)})"
    s, e, ctx = parts[part - 1]
    sig = next((l for l in lines if re.match(r"^\S.*\(", l)), lines[0])
    locs = [re.sub(r"\s+", " ", l.strip().rstrip(";")) for l in lines if DECL.match(l)]
    head = [f"/* {a:x} part {part} of {len(parts)}: lines {s + 1}-{e} of {len(lines)} */", sig,
            "/* locals: " + "; ".join(locs)[:1500] + " */"]
    if ctx:
        head.append("/* this part is inside: */")
        head += [f"/*   {c[:160]} */" for c in ctx]
    return "\n".join(head + lines[s:e])


def show(ix, a, full=False, budget=160, part=None):
    from .annotate import Annotator
    a = ix.func(a)
    code = ix.code(a)
    if code is None:
        return f"{a:x}: not decompiled (rk nav decomp {a:x})"

    def namer(c):
        t = ix.label(c, 40) if not ix.is_lib(c) else "lib"
        return t or ("U" if not ix.known(c) else None)
    code = Annotator(symbols=ix.symbols).callees(code, namer)
    lines = code.splitlines()
    if part is not None:
        return show_part(a, lines, part)
    if full or len(lines) <= budget:
        return code
    keep = [l for l in lines if re.search(r"\b(if|else|while|for|do|switch|case|return|goto)\b|FUN_|^\S|^\s*\}", l)
            and not re.match(r"^\s*(undefined|float|int|uint|char|short|bool|byte|ushort|code)\w*\s+\*?\w+;", l)]
    return "\n".join(keep) + f"\n/* skeleton: {len(keep)} of {len(lines)} lines; --full for all */"


def unread(ix, a, depth=4, helpers=False):
    a = ix.func(a)
    seen, todo = set(), [(a, 0)]
    while todo:
        f, d = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        if d < depth and not ix.is_lib(f):
            todo += [(c, d + 1) for c in set(ix.calls.get(f, []))]
    u = sorted((f for f in seen if ix.mark(f) in "SDU" and (helpers or len(ix.callers.get(f, ())) <= 30)),
               key=lambda f: -ix.size.get(f, 0))
    return "\n".join(f"{f:08x} {ix.mark(f)} {ix.size.get(f, 0):5d} callers {len(ix.callers.get(f, ()))} {ix.label(f)}"
                     for f in u) or "none"


def search(ix, pattern, limit=200):
    rx = re.compile(pattern)
    hits = [f"{a:08x} [{ix.mark(a)}] label: {t}" for a, t in sorted(ix.labels.items()) if rx.search(t)]
    hits += [f"{a:08x} [{ix.mark(a)}] name: {n}" for a, n in sorted(ix.name.items())
             if not n.startswith("FUN_") and rx.search(n)]
    for a, f in sorted(ix.files.items()):
        for n, line in enumerate(open(f, errors="ignore"), 1):
            if rx.search(line):
                hits.append(f"{a:08x} [{ix.mark(ix.func(a))}] {n}: {line.strip()[:140]}")
    return ("\n".join(hits[:limit]) + (f"\n... {len(hits) - limit} more" if len(hits) > limit else "") or
            "no matches") + f"\n(searched labels, Ghidra names and {len(ix.files)} decompiled functions)"


LABELS_HEADER = "# addr<TAB>label (curated; ntw-nav label ADDR TEXT)\n"


def _update_labels_file(path, a, text):
    """Locked read-modify-write of a two-column labels file: under an exclusive flock on the sidecar <path>.lock,
    re-read the file, set the one address, write a temp file beside it and os.replace it over the file. Keeps the
    file's leading comment lines (the default header when it has none). Returns the merged {addr: Symbol}."""
    import fcntl
    import stat
    import tempfile
    from . import symbols as S
    path = str(path)
    with open(path + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            header, syms, mode = [], {}, None
            if os.path.exists(path):
                mode = stat.S_IMODE(os.stat(path).st_mode)
                with open(path, encoding="utf-8", errors="replace") as r:
                    for line in r:
                        if not syms and line.startswith("#"):
                            header.append(line)
                        s = S.parse_line(line)
                        if s:
                            syms[s.addr] = s
            syms[a] = S.parse_line(f"{a:x}\t{text}\n")
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".labels-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w") as w:
                    w.write("".join(header) or LABELS_HEADER)
                    for k in sorted(syms):
                        w.write(f"{k:08x}\t{syms[k].text}\n")
                os.chmod(tmp, mode if mode is not None else 0o644)
                os.replace(tmp, path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
        finally:
            fcntl.flock(lk, fcntl.LOCK_UN)
    return syms


def set_label(ix, a, text):
    """Add or replace a curated label in the target's [data] labels file (two-column form). Returns the line.
    The write is a locked merge with the file on disk, and the index takes the merged set."""
    a = ix.func(a)
    merged = _update_labels_file(ix.t.data_path("labels"), a, text)
    for k, s in merged.items():
        ix.symbols.set(s)
        if not (ix.blind and s.text.startswith("?")):
            ix.labels[k] = s.text
    ix.labels[a] = text
    return f"{a:08x}\t{ix.labels[a]}"


def decomp(ix, addrs):
    from . import ghidra
    need = sorted({a for a in (ix.func(a) for a in addrs) if a not in ix.files})
    if not need:
        return "all decompiled"
    res = ghidra.decompile(ix.t, need)
    miss = [a for a in need if not res.get(a)]
    return f"decompiled {len(need)}: " + " ".join(f"{a:x}" for a in need) + \
        ("\nfailed: " + " ".join(f"{a:x}" for a in miss) if miss else "")


# ---- known: what is already written about an address or topic -------------------------------------------------------
def _addr_rx(ix):
    w = ix.hexw
    h = "[0-9a-f]{%d,%d}" % (w - 1, w)
    return re.compile(r"(?i)\bFUN_0*(%s)\b|\b0x(%s)\b|(?<![\w.])(%s)(?![\w.])" % (h, h, h))


def addrs_in(ix, text, bare=True):
    """Function addresses named in free text: FUN_x, 0x-prefixed, and (bare=True) bare hex tokens of the target's
    address width that hold both a digit and a letter. Only the target's [data] addr_range."""
    out = []
    for m in _addr_rx(ix).finditer(text):
        h = m.group(1) or m.group(2) or (m.group(3) if bare else None)
        if not h:
            continue
        if m.group(3) and not (re.search(r"\d", h) and re.search(r"[a-fA-F]", h)):
            continue
        a = int(h, 16)
        if ix.lo <= a < ix.hi and a not in out:
            out.append(a)
    return out


def known_sources(ix):
    """(label, path) of every place findings get written, in reading order: notes (*-re.md first), [data] cards,
    labels, kernels_status, every .md under [data] labs, todo.md last."""
    t, root = ix.t, ix.root
    order = t.data.get("notes_order", [])
    src = []
    for nd in ix.notes:
        notes = [f for f in glob.glob(nd + "/*.md") if not f.endswith(("CLAUDE.md", "todo.md"))]
        notes.sort(key=lambda f: (0 if f.endswith("-re.md") else 1,
                                  order.index(os.path.basename(f)[:-3]) if os.path.basename(f)[:-3] in order else 99, f))
        src += [(os.path.basename(f), f) for f in notes]
    rel = (lambda p: os.path.relpath(p, root)) if root else os.path.basename
    if t.data.get("cards"):
        src += [(rel(f), f) for f in sorted(glob.glob(str(resolve(t.data["cards"]))))]
    for k in ("labels", "kernels_status"):
        p = t.data_path(k)
        if p:
            src.append((rel(str(p)), str(p)))
    labs = t.data_path("labs")
    if labs:
        src += [(f"{labs.name}/" + os.path.relpath(f, labs), f)
                for f in sorted(glob.glob(str(labs) + "/**/*.md", recursive=True))]
    if not ix.blind:
        src += [("todo.md", os.path.join(nd, "todo.md")) for nd in ix.notes]
    return [(l, p) for l, p in src if os.path.isfile(p) and ".bak-" not in os.path.basename(p)]


def known(ix, query):
    """Lines already written about an address (its function entry and the address itself) or about words (every word
    on the line, any case): [(source label, line no, text)]. Plain grep over known_sources()."""
    words = query.split() if isinstance(query, str) else None
    if isinstance(query, int):
        a = query
        hs = {f"{a:x}", f"{ix.func(a):x}"}
        pat = r"(^|[^0-9a-fA-F])(FUN_|0x)?0*(" + "|".join(sorted(hs)) + r")([^0-9a-fA-F]|$)"
    else:
        pat = words[0]
    src = known_sources(ix)
    if not src:
        return []
    lab = {p: l for l, p in src}
    r = subprocess.run(["grep", "-HnIiE" if isinstance(query, int) else "-HnIiF", "-e", pat] + [p for _, p in src],
                       capture_output=True, text=True, errors="ignore")
    order = {p: i for i, (_, p) in enumerate(src)}
    kstatus = str(ix.t.data_path("kernels_status") or "")
    ksrc = ix.t.data_path("kernels_src")
    out = []
    for line in r.stdout.splitlines():
        p, n, text = None, None, None
        for path in lab:                                   # paths hold ':' and spaces: match the known prefix
            if line.startswith(path + ":"):
                n, _, text = line[len(path) + 1:].partition(":")
                p = path
                break
        if p is None or not n.isdigit():
            continue
        if words and not all(w.lower() in text.lower() for w in words[1:]):
            continue
        if p == kstatus and isinstance(query, int) and ksrc:
            k = text.split("\t")[0].strip()
            kf = os.path.join(str(ksrc), f"k_{k}.rs")
            text += f"   [kernel {os.path.relpath(kf, ix.root) if os.path.exists(kf) else 'no file'}]"
        out.append((order[p], lab[p], int(n), text.strip()))
    out.sort(key=lambda x: (x[0], x[2]))
    return [(l, n, t) for _, l, n, t in out]


def known_block(ix, a, limit=20, width=200):
    """The block card / show / the guard print first: what is already written about function a."""
    a0 = ix.func(a)
    ks = known(ix, a)
    head = f"== KNOWN {a0:x}: {len(ks)} line(s) already written" + (" (quote them; decode only what is missing)" if ks else
                                                                       " (nothing written yet)")
    L = [head] + [f"  {l}:{n}: {t[:width]}" for l, n, t in ks[:limit]]
    if len(ks) > limit:
        L.append(f"  ... +{len(ks) - limit} more: rk nav known {a0:x}")
    return "\n".join(L)


def wave_known(ix, tasks, out):
    """Scout wave guard: copy the task file to out with, on each task line, the lines already written about every
    address the line names; return the known blocks of all addresses (empty when nothing is written)."""
    blocks, done = [], set()
    with open(tasks) as f, open(out, "w") as w:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            extra = []
            for a in addrs_in(ix, line):
                ks = known(ix, a)
                if ks:
                    extra.append(f"ALREADY WRITTEN about {ix.func(a):x} (quote it, decode only what is missing): " +
                                 " | ".join(f"{l}:{n}: {t[:160]}" for l, n, t in ks[:12]) +
                                 (f" | +{len(ks) - 12} more (rk nav known {ix.func(a):x})" if len(ks) > 12 else ""))
                    if a not in done:
                        blocks.append(known_block(ix, a, limit=40))
                        done.add(a)
            w.write(line + ("  " + "  ".join(extra) if extra else "") + "\n")
    return "\n\n".join(blocks)


def known_cmd(ix, pos):
    q = " ".join(pos)
    ads = addrs_in(ix, q)
    if ads and all(t.lower().startswith(("fun_", "0x")) or addrs_in(ix, t) for t in pos):
        return "\n\n".join(known_block(ix, a, limit=10 ** 6) for a in ads)
    ks = known(ix, q)
    return "\n".join(f"{l}:{n}: {t[:240]}" for l, n, t in ks) or "nothing written"


# ---- graph queries (T7b): call tree, callers, mentions over the index -------------------------------------------------
def tree(ix, a, depth=3):
    """Call tree below function a, one line each; a function already printed is marked (above); library not expanded."""
    a = ix.func(a)
    out, seen = [], set()

    def walk(f, d):
        tag = f"{'  ' * d}{f:08x} {ix.mark(f)} {ix.size.get(f, 0):5d} {ix.label(f, 56)}"
        if f in seen:
            out.append(tag + " (above)")
            return
        seen.add(f)
        out.append(tag)
        if d < depth and not ix.is_lib(f):
            for c in sorted(set(ix.calls.get(f, []))):
                walk(c, d + 1)
    walk(a, 0)
    return "\n".join(out)


def callers(ix, a):
    """Functions with a direct E8 call or E9 jump (tail call) to a. Address-taken references are not listed
    (see docs/rk.md, nav); the output does not say which kind each caller has."""
    a = ix.func(a)
    return "\n".join(f"{c:08x} {ix.mark(c)} {ix.size.get(c, 0):5d} {ix.label(c)}"
                     for c in sorted(ix.callers.get(a, []))) or "none (vtable / pointer)"


def refs(ix, a):
    """Every mention of function a in the notes and [data] mention_files: file:line: text."""
    a = ix.func(a)
    return "\n".join(f"{f}:{n}: {t[:200]}" for _, f, n, t in ix.mentions().get(a, [])) or "no mentions"


# ---- CLI -------------------------------------------------------------------------------------------------------------
def run(t, argv):
    """Old ntw_nav argument form: [cmd, args...] -> printed text (and exit code 3 for wave-known hits)."""
    cmd, args = argv[0], argv[1:]
    flags = {a for a in args if a.startswith("--")}
    depth = int(args[args.index("--depth") + 1]) if "--depth" in args else None
    part = int(args[args.index("--part") + 1]) if "--part" in args else None
    pos = [a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] not in ("--depth", "--part"))]
    ix = Index(t)
    ix.raw = "--raw" in flags
    if cmd == "card":
        return "\n\n".join(known_block(ix, parse_addr(a)) + "\n" + card(ix, parse_addr(a)) for a in pos), 0
    if cmd == "show":
        return known_block(ix, parse_addr(pos[0])) + "\n" + show(ix, parse_addr(pos[0]), full="--full" in flags,
                                                                 part=part), 0
    if cmd == "known":
        return known_cmd(ix, pos), 0
    if cmd == "wave-known":
        b = wave_known(ix, pos[0], pos[1])
        return b, (3 if b else 0)
    if cmd == "tree":
        return tree(ix, parse_addr(pos[0]), depth or 3), 0
    if cmd == "callers":
        return callers(ix, parse_addr(pos[0])), 0
    if cmd == "refs":
        return refs(ix, parse_addr(pos[0])), 0
    if cmd == "unread":
        return unread(ix, parse_addr(pos[0]), depth or 4, "--all" in flags), 0
    if cmd == "search":
        return search(ix, pos[0]), 0
    if cmd == "label":
        return set_label(ix, parse_addr(pos[0]), " ".join(pos[1:])), 0
    if cmd == "decomp":
        return decomp(ix, [parse_addr(a) for a in pos]), 0
    raise ValueError(f"unknown nav command {cmd}")


def add_cli(sub):
    from . import target as T
    p = sub.add_parser("nav", help="navigator: known, card, show, search, tree, callers, refs, unread, label, "
                                   "wave-known, decomp")
    s = p.add_subparsers(dest="cmd", required=True)
    helps = {"known": "lines already written about addresses or words", "card": "one card per function",
             "show": "decompiled C with callees labelled (--full, --raw, --part N)", "search": "regex over labels, "
             "names and decompiled C", "tree": "call tree below a function (--depth N)",
             "callers": "who calls a function (labelled)", "refs": "every mention of a function in the notes",
             "unread": "unread functions in a call tree (--depth N, --all)",
             "label": "add or replace a curated label (ADDR TEXT)", "wave-known": "scout wave guard (TASKS OUT)",
             "decomp": "decompile missing functions in one Ghidra batch"}
    forms = {"label": ("rk [-t TARGET] nav label ADDR TEXT",
                       "Writes the target's labels file. A label already at ADDR is replaced by TEXT. A TEXT that starts "
                       "with ? is an unverified scout read.")}
    for name, h in helps.items():
        usage, desc = forms.get(name, (None, None))
        c = s.add_parser(name, help=h, usage=usage, description=desc)
        c.add_argument("args", nargs=argparse.REMAINDER)

        def go(a, name=name):
            text, code = run(T.load(a.target), [name] + a.args)
            if text:
                print(text)
            if code:
                sys.exit(code)
        c.set_defaults(func=go, passthrough=True)
