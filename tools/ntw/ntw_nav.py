"""ntw-nav: fast navigation of Napoleon.exe functions for reverse-engineering sessions and scout agents.

Usage: ntw-nav <command> [args]   (wrapper ~/tools/ntw-nav; or python3 ~/ntw-ai-bridge/tools/ntw_nav.py)
  known ADDR... | WORDS  what is already written: every line naming the function (or holding all the words) in the
                        Research notes, fsim cards, re/labels.tsv, kernels/status.tsv, lab .md files and todo.md
                        (file:line). card and show print this block first.
  card ADDR...          one card per function: size, label, callers / callees (labelled, U = unread), coverage
                        windows, notes mentions, constants, fields read / written, globals, strings
  show ADDR [--full] [--raw]  decompiled C (typed view from ~/ghidra_ntw/out_typed when present) with known callees labelled inline; long functions as a skeleton unless --full
  show ADDR --part N    part N of a long function (about 100 lines, cut where a statement ends), with its locals
                        and the blocks it sits inside; --part 0 prints the part count
  tree ADDR [--depth N] call tree below a function, one line each (library code not expanded)
  callers ADDR          who calls it (labelled)
  refs ADDR             every mention in the notes, sim, DLL and tools (file:line: text)
  search PATTERN        decompiled functions whose C matches a regex (e.g. '0x37c\\)' or '1\\.5')
  unread ADDR [--depth N] [--all]  unread functions in a call tree, largest first (scout work lists);
                        helpers with over 30 callers are left out unless --all
  label ADDR TEXT       add or replace a curated label (re/labels.tsv)
  decomp ADDR...        decompile missing functions in one Ghidra batch (uses the shared ndec lock)
ADDR: 0x80f5e0, 80f5e0 or FUN_0080f5e0; an address inside a function means that function.
Marks: K described (curated label, or named in the notes / sim / DLL / tools), S scout read only, D decompiled\nonly, U untouched.\nLabels starting '?' are unverified scout reads; '~' marks a raw snippet from the notes, not a definition. Library ranges (Lua
0xfe0000-0x1010000, CRT >= 0x1200000) are marked L and not expanded.
"""
import bisect
import glob
import os
import re
import subprocess
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOTES = "/mnt/c/Users/Mjaklitsch/OneDrive/Desktop/Total War Files and Folders/NTW Research"
OUT = os.path.expanduser("~/ghidra_ntw/out")
TYPED = os.path.expanduser("~/ghidra_ntw/out_typed")
LABELS = os.path.join(ROOT, "re/labels.tsv")
BLIND = bool(os.environ.get("NTW_NAV_BLIND"))   # hide '?' scout labels and todo.md (for independent re-reads)
FUNCS = os.path.join(ROOT, "re/coverage/functions.txt")
DOC_ORDER = ["melee-re", "movement-re", "fire-behaviour-re", "unit-state-re", "combat-re", "morale-fatigue-re",
             "order-semantics-re", "turn-clips-re", "formation-shapes-re", "terrain-re", "engine-reverse-engineering"]


def is_lib(a):
    return 0xfe0000 <= a < 0x1010000 or a >= 0x1200000


class Index:
    def __init__(self):
        self.ent, self.size, self.name, self.calls = [], {}, {}, {}
        for line in open(FUNCS):
            p = line.split()
            a = int(p[0], 16)
            self.ent.append(a)
            self.size[a], self.name[a] = int(p[1]), p[2]
            self.calls[a] = [int(x, 16) for x in p[4:] if ":" not in x]
        self.ent.sort()
        self.callers = defaultdict(set)
        for f, cs in self.calls.items():
            for c in cs:
                self.callers[c].add(f)
        self.files = {}
        for f in glob.glob(OUT + "/f_*.c"):
            try:
                self.files.setdefault(int(os.path.basename(f)[2:-2], 16), f)
            except ValueError:
                pass
        self.labels = {}
        if os.path.exists(LABELS):
            for line in open(LABELS):
                if "\t" in line and not line.startswith("#"):
                    a, t = line.rstrip("\n").split("\t", 1)
                    if not (BLIND and t.startswith("?")):
                        self.labels[int(a, 16)] = t
        self._mentions = None

    def func(self, a):
        """Entry of the function containing address a (or a itself when unknown to Ghidra)."""
        i = bisect.bisect_right(self.ent, a) - 1
        if i >= 0 and a < self.ent[i] + max(self.size[self.ent[i]], 1):
            return self.ent[i]
        return a

    def mentions(self):
        """function entry -> [(rank, file, line no, text)] from notes, sim, DLL and tools."""
        if self._mentions is not None:
            return self._mentions
        m = defaultdict(list)
        files = sorted(glob.glob(NOTES + "/*.md"), key=lambda f: (
            DOC_ORDER.index(os.path.basename(f)[:-3]) if os.path.basename(f)[:-3] in DOC_ORDER else 99, f))
        files += sorted(glob.glob(ROOT + "/sim/*.py")) + sorted(glob.glob(ROOT + "/dll/*.c")) + \
            sorted(glob.glob(ROOT + "/tools/*.py"))
        rx = re.compile(r"(?:FUN_00|FUN_0|0x)([0-9a-fA-F]{6,7})\b")
        for rank, f in enumerate(files):
            if f.endswith(("ntw_nav.py", "covreport.py", "covphase.py", "CLAUDE.md")) or (BLIND and f.endswith("todo.md")):
                continue
            short = os.path.relpath(f, NOTES) if f.startswith(NOTES) else os.path.relpath(f, ROOT)
            for n, line in enumerate(open(f, errors="ignore"), 1):
                for fa in {self.func(int(x, 16)) for x in rx.findall(line) if 0x401000 <= int(x, 16) < 0x1400000}:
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
        if is_lib(a):
            return "L"
        if any(f not in ("todo.md",) for _, f, _, _ in self.mentions().get(a, ())) or \
                (a in self.labels and not self.labels[a].startswith("?")):
            return "K"
        return "S" if a in self.labels else ("D" if a in self.files else "U")

    def cov(self, a):
        out = []
        for f in sorted(glob.glob(ROOT + "/runs/cov*_cov.txt")):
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

    raw = False

    def code(self, a):
        t = os.path.join(TYPED, f"f_{a:x}.c")
        if not self.raw and os.path.exists(t):
            return "/* typed view (struct/field names UNVERIFIED, re/fields/); --raw for plain Ghidra */\n" + open(t, errors="ignore").read()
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
        L.append("decompiled: no (ntw-nav decomp ADDR)")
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
    g = sorted(set(re.findall(r"\bDAT_([0-9a-f]{8})", code)))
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
    a = ix.func(a)
    code = ix.code(a)
    if code is None:
        return f"{a:x}: not decompiled (ntw-nav decomp {a:x})"

    def lab(m):
        c = int(m.group(1), 16)
        t = ix.label(c, 40) if not is_lib(c) else "lib"
        return m.group(0) + (f"/*{t}*/" if t else ("/*U*/" if not ix.known(c) else ""))
    code = re.sub(r"\bFUN_([0-9a-f]{8})\b", lab, code)
    lines = code.splitlines()
    if part is not None:
        return show_part(a, lines, part)
    if full or len(lines) <= budget:
        return code
    keep = [l for l in lines if re.search(r"\b(if|else|while|for|do|switch|case|return|goto)\b|FUN_|^\S|^\s*\}", l)
            and not re.match(r"^\s*(undefined|float|int|uint|char|short|bool|byte|ushort|code)\w*\s+\*?\w+;", l)]
    return "\n".join(keep) + f"\n/* skeleton: {len(keep)} of {len(lines)} lines; --full for all */"


def tree(ix, a, depth=3):
    a = ix.func(a)
    out, seen = [], set()

    def walk(f, d):
        tag = f"{'  ' * d}{f:08x} {ix.mark(f)} {ix.size.get(f, 0):5d} {ix.label(f, 56)}"
        if f in seen:
            out.append(tag + " (above)")
            return
        seen.add(f)
        out.append(tag)
        if d < depth and not is_lib(f):
            for c in sorted(set(ix.calls.get(f, []))):
                walk(c, d + 1)
    walk(a, 0)
    return "\n".join(out)


def unread(ix, a, depth=4, helpers=False):
    a = ix.func(a)
    seen, todo = set(), [(a, 0)]
    while todo:
        f, d = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        if d < depth and not is_lib(f):
            todo += [(c, d + 1) for c in set(ix.calls.get(f, []))]
    u = sorted((f for f in seen if ix.mark(f) in "SDU" and (helpers or len(ix.callers.get(f, ())) <= 30)),
               key=lambda f: -ix.size.get(f, 0))
    return "\n".join(f"{f:08x} {ix.mark(f)} {ix.size.get(f, 0):5d} callers {len(ix.callers.get(f, ()))} {ix.label(f)}"
                     for f in u) or "none"


def decomp(ix, addrs):
    need = [ix.func(a) for a in addrs]
    need = sorted({a for a in need if a not in ix.files})
    if not need:
        return "all decompiled"
    r = subprocess.run([os.path.expanduser("~/tools/ndec")] + [f"0x{a:x}" for a in need],
                       capture_output=True, text=True)
    return f"decompiled {len(need)}: " + " ".join(f"{a:x}" for a in need) + ("\n" + r.stdout[-400:] if r.returncode else "")


# ---- known: what is already written about an address or topic (lead 2026-11-17 12:43; user 12:42: a guard, not notes) ----
LABS = "/mnt/d/ntw-labs"
CARDS = os.path.join(ROOT, "fastsim/cards")
KSTATUS = os.path.join(ROOT, "kernels/status.tsv")
ADDR_RX = re.compile(r"(?i)\bFUN_00([0-9a-f]{6,7})\b|\b0x([0-9a-f]{6,7})\b|(?<![\w.])([0-9a-f]{6,7})(?![\w.])")


def addrs_in(text, bare=True):
    """Exe function addresses named in free text: FUN_00xxxxxx, 0x-prefixed, and (bare=True) bare 6-7 hex tokens that
    hold both a digit and a letter. Only the exe range 0x401000-0x1400000."""
    out = []
    for m in ADDR_RX.finditer(text):
        h = m.group(1) or m.group(2) or (m.group(3) if bare else None)
        if not h:
            continue
        if m.group(3) and not (re.search(r"\d", h) and re.search(r"[a-fA-F]", h)):
            continue
        a = int(h, 16)
        if 0x401000 <= a < 0x1400000 and a not in out:
            out.append(a)
    return out


def known_sources():
    """(label, path) of every place findings get written, in reading order: the Research notes (*-re.md first), the
    fsim cards, re/labels.tsv, kernels/status.tsv, every .md under the lab folder, todo.md last."""
    notes = [f for f in glob.glob(NOTES + "/*.md") if not f.endswith(("CLAUDE.md", "todo.md"))]
    notes.sort(key=lambda f: (0 if f.endswith("-re.md") else 1,
                              DOC_ORDER.index(os.path.basename(f)[:-3]) if os.path.basename(f)[:-3] in DOC_ORDER else 99, f))
    src = [(os.path.basename(f), f) for f in notes]
    src += [("fastsim/cards/" + os.path.basename(f), f) for f in sorted(glob.glob(CARDS + "/*.md"))]
    src += [("re/labels.tsv", LABELS), ("kernels/status.tsv", KSTATUS)]
    src += [("ntw-labs/" + os.path.relpath(f, LABS), f) for f in sorted(glob.glob(LABS + "/**/*.md", recursive=True))]
    if not BLIND:
        src.append(("todo.md", os.path.join(NOTES, "todo.md")))
    return [(l, p) for l, p in src if os.path.isfile(p) and ".bak-" not in os.path.basename(p)]


def known(query, ix=None):
    """Lines already written about an address (its function entry and the address itself) or about words (every word
    on the line, any case): [(source label, line no, text)]. Plain grep over known_sources()."""
    words = query.split() if isinstance(query, str) else None
    if isinstance(query, int):
        a = query
        hs = {f"{a:x}"} | ({f"{ix.func(a):x}"} if ix else set())
        pat = r"(^|[^0-9a-fA-F])(FUN_|0x)?0*(" + "|".join(sorted(hs)) + r")([^0-9a-fA-F]|$)"
    else:
        pat = re.escape(words[0])
    src = known_sources()
    lab = {p: l for l, p in src}
    r = subprocess.run(["grep", "-HnIiE" if isinstance(query, int) else "-HnIiF", "-e",
                        pat if isinstance(query, int) else words[0]] + [p for _, p in src],
                       capture_output=True, text=True, errors="ignore")
    order = {p: i for i, (_, p) in enumerate(src)}
    out = []
    for line in r.stdout.splitlines():
        p, n, text = None, None, None
        for path in lab:                                   # paths hold ':' and spaces: match the known prefix
            if line.startswith(path + ":"):
                rest = line[len(path) + 1:]
                n, _, text = rest.partition(":")
                p = path
                break
        if p is None or not n.isdigit():
            continue
        if words and not all(w.lower() in text.lower() for w in words[1:]):
            continue
        if p == KSTATUS and isinstance(query, int):
            k = text.split("\t")[0].strip()
            kf = os.path.join(ROOT, f"kernels/rs/src/k/k_{k}.rs")
            text += f"   [kernel {os.path.relpath(kf, ROOT) if os.path.exists(kf) else 'no file'}]"
        out.append((order[p], lab[p], int(n), text.strip()))
    out.sort(key=lambda x: (x[0], x[2]))
    return [(l, n, t) for _, l, n, t in out]


def known_block(ix, a, limit=20, width=200):
    """The block card / show / the hook print first: what is already written about function a."""
    a0 = ix.func(a) if ix else a
    ks = known(a, ix)
    head = f"== KNOWN {a0:x}: {len(ks)} line(s) already written" + (" (quote them; decode only what is missing)" if ks else
                                                                       " (nothing written yet)")
    L = [head] + [f"  {l}:{n}: {t[:width]}" for l, n, t in ks[:limit]]
    if len(ks) > limit:
        L.append(f"  ... +{len(ks) - limit} more: ntw-nav known {a0:x}")
    return "\n".join(L)


def wave_known(tasks, out):
    """scout_wave.sh guard: copy the task file to out with, on each task line, the lines already written about every
    address the line names; return the known blocks of all addresses (empty when nothing is written)."""
    ix = Index()
    blocks, done = [], set()
    with open(tasks) as f, open(out, "w") as w:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            extra = []
            for a in addrs_in(line):
                ks = known(a, ix)
                if ks:
                    extra.append(f"ALREADY WRITTEN about {ix.func(a):x} (quote it, decode only what is missing): " +
                                 " | ".join(f"{l}:{n}: {t[:160]}" for l, n, t in ks[:12]) +
                                 (f" | +{len(ks) - 12} more (ntw-nav known {ix.func(a):x})" if len(ks) > 12 else ""))
                    if a not in done:
                        blocks.append(known_block(ix, a, limit=40))
                        done.add(a)
            w.write(line + ("  " + "  ".join(extra) if extra else "") + "\n")
    return "\n\n".join(blocks)


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return
    cmd, args = argv[0], argv[1:]
    flags = {a for a in args if a.startswith("--")}
    depth = int(args[args.index("--depth") + 1]) if "--depth" in args else None
    part = int(args[args.index("--part") + 1]) if "--part" in args else None
    pos = [a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] not in ("--depth", "--part"))]
    ix = Index()
    ix.raw = "--raw" in flags
    if cmd == "card":
        print("\n\n".join(known_block(ix, parse_addr(a)) + "\n" + card(ix, parse_addr(a)) for a in pos))
    elif cmd == "show":
        print(known_block(ix, parse_addr(pos[0])))
        print(show(ix, parse_addr(pos[0]), full="--full" in flags, part=part))
    elif cmd == "known":
        q = " ".join(pos)
        ads = addrs_in(q)
        if ads and all(t.lower().startswith(("fun_", "0x")) or addrs_in(t) for t in pos):
            print("\n\n".join(known_block(ix, a, limit=10 ** 6) for a in ads))
        else:
            ks = known(q)
            print("\n".join(f"{l}:{n}: {t[:240]}" for l, n, t in ks) or "nothing written")
    elif cmd == "wave-known":
        b = wave_known(pos[0], pos[1])
        if b:
            print(b)
            sys.exit(3)
    elif cmd == "tree":
        print(tree(ix, parse_addr(pos[0]), depth or 3))
    elif cmd == "unread":
        print(unread(ix, parse_addr(pos[0]), depth or 4, "--all" in flags))
    elif cmd == "callers":
        a = ix.func(parse_addr(pos[0]))
        print("\n".join(f"{c:08x} {ix.mark(c)} {ix.size.get(c, 0):5d} {ix.label(c)}"
                        for c in sorted(ix.callers.get(a, []))) or "none (vtable / pointer)")
    elif cmd == "refs":
        a = ix.func(parse_addr(pos[0]))
        print("\n".join(f"{f}:{n}: {t[:200]}" for _, f, n, t in ix.mentions().get(a, [])) or "no mentions")
    elif cmd == "search":
        rx = re.compile(pos[0])
        hits = [f"{a:08x} [{ix.mark(a)}] label: {t}" for a, t in sorted(ix.labels.items()) if rx.search(t)]
        hits += [f"{a:08x} [{ix.mark(a)}] name: {n}" for a, n in sorted(ix.name.items())
                 if not n.startswith("FUN_") and rx.search(n)]
        for a, f in sorted(ix.files.items()):
            for n, line in enumerate(open(f, errors="ignore"), 1):
                if rx.search(line):
                    hits.append(f"{a:08x} [{ix.mark(ix.func(a))}] {n}: {line.strip()[:140]}")
        print("\n".join(hits[:200]) + (f"\n... {len(hits) - 200} more" if len(hits) > 200 else "") or "no matches")
        print(f"(searched labels, Ghidra names and {len(ix.files)} decompiled functions)")
    elif cmd == "label":
        a = ix.func(parse_addr(pos[0]))
        ix.labels[a] = " ".join(pos[1:])
        with open(LABELS, "w") as w:
            w.write("# addr<TAB>label (curated; ntw-nav label ADDR TEXT)\n")
            for k in sorted(ix.labels):
                w.write(f"{k:08x}\t{ix.labels[k]}\n")
        print(f"{a:08x}\t{ix.labels[a]}")
    elif cmd == "decomp":
        print(decomp(ix, [parse_addr(a) for a in pos]))
    else:
        print(f"unknown command {cmd}\n" + __doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
