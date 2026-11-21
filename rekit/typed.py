"""Typed field layout: merge scout field harvests into one fields.tsv (port of ntw-ai-bridge tools/fields_merge.py).

    from rekit.typed import merge_fields
    merge_fields(fields_dir, out_dir) -> summary line       # reads fields_dir/raw/*.tsv and fields_dir/manual.tsv

    rk typed merge-fields --out DIR [--fields DIR]          # --fields defaults to the target's data.fields

Per (struct, offset) the best fact wins: manual > conf H > M > L, then DLL sources over notes over sim, then most
sources. Overlaps (a vec3 over a float) keep the better fact. L-only names get a _q suffix (UNVERIFIED guesses; so
are M meanings). Writes fields.tsv, conflicts.txt and verified.txt into out_dir.
"""
import collections
import csv
import glob
import math
import re
import struct
import tempfile
from pathlib import Path

import numpy as np

from . import nav
from . import target as T
from .pe import for_target

STRUCT = {"unit": "Unit", "group": "Group", "soldier": "Soldier", "entity": "Entity", "behaviour": "Behaviour",
          "fire_cmd": "FireCmd", "melee_cmd": "MeleeCmd", "missile_cmd": "MissileCmd", "stats": "UnitStats",
          "general": "General", "projectile": "Projectile", "battle": "Battle", "gun": "Gun", "crew": "Crew", "team": "Team"}
JUNK = {"this", "x", "ctx", "unresolvedthis", "unresolved_this", "ctxobj", "ctx_obj", "wrapper", "entry", "record", "obj", "object", "unknown"}
SIZE = {"vec3": 12, "byte": 1, "bool": 1, "short": 2, "ushort": 2}
CONF = {"X": 4, "H": 3, "M": 2, "L": 1}


def sname(o):
    o = o.strip().lower()
    if o in STRUCT:
        return STRUCT[o]
    if o.startswith("other:"):
        if o[6:] in JUNK:
            return None
        return "".join(w.capitalize() for w in re.split(r"[_\W]+", o[6:]) if w)
    return None


def norm_type(t):
    t = t.strip().lower()
    if t.startswith("ptr:"):
        s = sname(t[4:])
        return f"ptr:{s}" if s else "ptr"
    if t.startswith("array") or t in ("?", ""):
        return "int"
    return t if t in ("int", "uint", "float", "byte", "bool", "short", "ushort", "vec3", "ptr") else "int"


def src_rank(src):
    return 2 if "dll/" in src or src.startswith(("ai_bridge", "hooks_")) else 0 if ".py" in src else 1


def read_facts(fields_dir):
    facts = collections.defaultdict(list)
    fields_dir = Path(fields_dir)
    files = sorted(glob.glob(str(fields_dir / "raw" / "*.tsv")))
    if (fields_dir / "manual.tsv").exists():
        files.append(str(fields_dir / "manual.tsv"))
    for f in files:
        manual = "manual" in f
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                p = line.rstrip("\n").split("\t")
                if len(p) < 5 or line.startswith("#"):
                    continue
                s = sname(p[0])
                m = re.fullmatch(r"(?:\+?0x)?([0-9a-fA-F]{1,5})", p[1].strip())
                if not s or not m:
                    continue
                off = int(m.group(1), 16)
                name = re.sub(r"\W+", "_", p[3].strip().lower()).strip("_") or "unk"
                conf = "X" if manual else (p[4].strip()[:1].upper() or "L")
                src = p[5].strip() if len(p) > 5 else Path(f).stem
                facts[(s, off)].append((CONF.get(conf, 1), src_rank(src), norm_type(p[2]), name, src))
    return facts


def merge_fields(fields_dir, out_dir):
    facts = read_facts(fields_dir)
    out, conflicts = {}, []
    for (s, off), fs in facts.items():
        names = collections.Counter(x[3] for x in fs if x[3] != "unk")
        best = max(fs, key=lambda x: (x[0], x[1], names.get(x[3], 0), x[3] != "unk"))
        if len({x[3] for x in fs if x[3] != "unk"}) > 1 or len({x[2] for x in fs}) > 1:
            conflicts.append(f"{s}+0x{off:x}: " + "; ".join(sorted({f'{x[3]}:{x[2]}({"LMHX"[x[0]-1]})' for x in fs})))
        out[(s, off)] = (best, len(fs))

    rows = collections.defaultdict(list)
    for (s, off), (b, n) in out.items():
        rows[s].append((off, b, n))
    # guns are bodies like men and horses (shared vtable methods): inherit the Soldier body fields below 0x200
    have = {off for off, _, _ in rows["Gun"]}
    for off, b, n in list(rows["Soldier"]):
        if off < 0x200 and off not in have:
            rows["Gun"].append((off, (b[0], -1, b[2], b[3], "inherit:Soldier"), 0))

    lines = ["# UNVERIFIED field layout merged from notes/DLL/sim by tools/fields_merge.py. _q = low-confidence guess."]
    kept = 0
    for s in sorted(rows):
        # better facts claim their bytes first
        claim = {}
        for off, b, n in sorted(rows[s], key=lambda r: (-r[1][0], -r[1][1], -r[2])):
            sz = SIZE.get(b[2], 4)
            if any(o in claim for o in range(off, off + sz)):
                continue
            for o in range(off, off + sz):
                claim[o] = off
            name = b[3] + ("_q" if b[0] == 1 else "")
            claim[("row", off)] = (b[2], name, b[4])
        seen = collections.Counter()
        for off in sorted(k for k in claim if isinstance(k, int) and claim[k] == k):
            t, name, src = claim[("row", off)]
            seen[name] += 1
            if seen[name] > 1:
                name = f"{name}_{off:x}"
            lines.append(f"{s}\t0x{off:x}\t{t}\t{name}\t{src}")
            kept += 1

    # fields the DLL reads in the live game with a high-confidence fact: treat as verified
    ver = sorted(f"{s}\t0x{off:x}\t{b[3]}\t{b[4]}" for (s, off), (b, n) in out.items()
                 if any(x[0] >= 3 and x[1] == 2 for x in facts[(s, off)]))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "verified.txt").write_text("# fields read by the DLL in the live game (H facts from dll/*.c)\n" + "\n".join(ver) + "\n", encoding="utf-8")
    (out_dir / "fields.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out_dir / "conflicts.txt").write_text("\n".join(sorted(conflicts)) + "\n", encoding="utf-8")
    return (f"{kept} fields in {len(rows)} structs; {len(conflicts)} conflicts; structs: "
            + " ".join(f"{s}:{sum(1 for l in lines if l.startswith(s + chr(9)))}" for s in sorted(rows)))


def add_cli(sub):
    p = sub.add_parser("typed", help="typed field layout: merge-fields").add_subparsers(dest="cmd", required=True)

    def merge(a):
        fields = Path(a.fields) if a.fields else T.load(a.target).data_path("fields")
        print(merge_fields(fields, a.out))
    c = p.add_parser("merge-fields", help="merge raw/*.tsv + manual.tsv into fields.tsv, conflicts.txt, verified.txt")
    c.add_argument("--fields", help="fields directory (default: the target's data.fields)")
    c.add_argument("--out", required=True, help="directory to write the three files into")
    c.set_defaults(func=merge)

    def vtables(a):
        if not (a.show or a.out):
            raise ValueError("typed vtables: --out is required unless --show")
        t = T.load(a.target)
        pe = for_target(t)
        vt = load_vtable_map(T.ROOT / "targets" / t.name / "vtable_structs.tsv")
        summary = write_vtable_sigs(pe, vt, a.out) if a.out else None
        if a.show:
            print(vtable_show(pe, vt), end="")
        else:
            print(summary)
    c = p.add_parser("vtables", help="this-type signatures of the methods in known vtables (sigs_vtable.tsv)")
    c.add_argument("--out", help="file to write the signatures into (required unless --show)")
    c.add_argument("--show", action="store_true", help="print the per-vtable slot counts and the summary")
    c.set_defaults(func=vtables)
    _add_typed_tools_cli(p)


# ---- vtables (port of ntw-ai-bridge tools/vtables.py) -------------------------------------------------------------
BODY = {"Soldier", "Gun", "Team", "Entity"}  # men, horses, guns, limber teams share a body base (50+ common methods)


def load_vtable_map(path):
    """{vtable VA: struct name} from a vtable_structs.tsv file (file order kept)."""
    vt = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        a, name = line.split("\t")
        vt[int(a, 16)] = name.strip()
    return vt


def _vtable_scan(pe, vt_map):
    """(rows, slot lines, vtable start count, summary line) for the vtables in vt_map."""
    text = pe.text()
    tsize = min(text.vsize, text.raw_size)          # the script read .text as min(vsize, raw size)
    tb = pe.bytes_of(text)[:tsize]
    code_lo = pe.base + text.rva

    def is_code(v):
        return v is not None and code_lo <= v < code_lo + tsize

    def dword(va):
        for s in pe.sections:
            lo = pe.base + s.rva
            if lo <= va < lo + min(s.vsize, s.raw_size):
                return pe.u32(va)
        return None

    # every vtable start: imm32 stored by "mov dword [reg(+disp8)], imm32" in .text that points at a code pointer
    starts = set(vt_map)
    for i in np.flatnonzero(pe.array(text)[:tsize] == 0xC7).tolist():
        m = tb[i + 1] if i + 1 < tsize else 0
        imm = None
        if m in (0, 1, 2, 3, 6, 7):
            imm = struct.unpack_from("<I", tb, i + 2)[0] if i + 6 <= tsize else None
        elif 0x40 <= m <= 0x47 and m not in (0x44, 0x45):
            imm = struct.unpack_from("<I", tb, i + 3)[0] if i + 7 <= tsize else None
        if imm and not is_code(imm) and is_code(dword(imm)):
            starts.add(imm)

    owner, slots, slot_lines = {}, {}, []
    for vt, s in vt_map.items():
        i = 0
        while i < 400:
            v = dword(vt + 4 * i)
            if not is_code(v) or (i and vt + 4 * i in starts):
                break
            owner.setdefault(v, set()).add(s)
            slots.setdefault(v, []).append(f"{vt:x}+{4 * i:x}")
            i += 1
        slot_lines.append(f"{vt:x} {s}: {i} slots")
    for o in owner.values():
        if len(o) > 1 and o <= BODY:
            o.clear()
            o.add("Soldier")                        # Soldier doubles as the body base type
    rows = [f"{a:x}\tthis\t{next(iter(o))}\tvt:{slots[a][0]}" for a, o in sorted(owner.items()) if len(o) == 1]
    counts = collections.Counter(next(iter(o)) for o in owner.values() if len(o) == 1)
    summary = (f"{len(rows)} methods typed; {sum(len(o) > 1 for o in owner.values())} shared base methods skipped; "
               f"{dict(counts)}")
    return rows, slot_lines, len(starts), summary


def vtable_sigs(pe, vt_map):
    """Rows 'addr<TAB>this<TAB>Struct<TAB>vt:VTABLE+slot' for every method typed by one vtable."""
    return _vtable_scan(pe, vt_map)[0]


def vtable_show(pe, vt_map):
    """The --show text: slot count per vtable, the vtable start count and the summary line."""
    _, slot_lines, nstarts, summary = _vtable_scan(pe, vt_map)
    return "\n".join(slot_lines + [f"{nstarts} vtable starts found", summary]) + "\n"


def write_vtable_sigs(pe, vt_map, out_file):
    """Write sigs_vtable.tsv to out_file; returns the summary line."""
    rows, _, _, summary = _vtable_scan(pe, vt_map)
    Path(out_file).write_bytes(("\n".join(rows) + "\n").encode("utf-8"))
    return summary


# ---- typed-view tools (port of ntw-ai-bridge tools/type_infer.py, type_prop.py, fields_unknown.py,
# ---- fields_fnwave.py, sigs_merge.py). Each returns its stdout text; UNVERIFIED guesses throughout. ---------------------
_STEP = {"int": 4, "uint": 4, "undefined4": 4, "float": 4, "char": 1, "byte": 1, "undefined": 1, "short": 2,
         "ushort": 2, "undefined2": 2, "int3": 1}


def _decomp_files(d):
    return glob.glob(str(Path(d) / "f_*.c"))


def _fn_addr(f):
    try:
        return int(Path(f).stem[2:], 16)
    except ValueError:
        return None


def _t8_offsets(code, var):
    m = re.search(r"\n\s*(\w+)\s*(\*?)\s*" + var + r";", code) or re.search(r"[(,]\s*(\w+)\s*(\*?)\s*" + var + r"[,)]", code)
    step = _STEP.get(m.group(1), 4) if m and m.group(2) else 1
    offs = set()
    for x in re.finditer(r"\b" + var + r" \+ (0x[0-9a-f]+|\d+)\)", code):
        offs.add(int(x.group(1), 0) * step)
    if step > 1:
        for x in re.finditer(r"\b" + var + r"\[(0x[0-9a-f]+|\d+)\]", code):
            offs.add(int(x.group(1), 0) * step)
        if re.search(r"\*" + var + r"\b", code):
            offs.add(0)
    return offs


def _t8_guess(offs, fields, owners, mn=1.0):
    sig = {o for o in offs if o >= 0x10}
    if not sig:
        return None
    sc = {}
    for s, fs in fields.items():
        hit = sig & fs
        if len(hit) < 2 or max(hit) < 0x100 or len(hit) < 0.5 * len(sig):
            continue
        sc[s] = sum(1.0 / owners[o] for o in hit) * len(hit) / len(sig)
    r = sorted(sc.items(), key=lambda kv: -kv[1])
    if r and r[0][1] >= mn and (len(r) < 2 or r[0][1] >= 2 * r[1][1]):
        return r[0]
    return None


def type_infer(fields_tsv, out_dir_c, sigs_manual, out_file):
    """Guess the struct of each function's this (ECX) and param_1..6 from the offsets it reads. Writes sigs.tsv-style
    rows to out_file (plus sigs_manual rows when that file exists). Returns the stdout line."""
    fields = collections.defaultdict(set)
    for l in open(fields_tsv, encoding="utf-8", errors="replace"):
        p = l.split("\t")
        if len(p) >= 4 and not l.startswith("#"):
            fields[p[0]].add(int(p[1], 16))
    fields = {s: o for s, o in fields.items() if len(o) >= 5}
    owners = collections.Counter(o for s in fields.values() for o in s)
    rows, n = [], collections.Counter()
    for f in _decomp_files(out_dir_c):
        a = _fn_addr(f)
        if a is None:
            continue
        code = open(f, encoding="utf-8", errors="replace").read()
        for var, slot in [("in_ECX", "this")] + [(f"param_{i}", str(i)) for i in range(1, 7)]:
            if var not in code:
                continue
            g = _t8_guess(_t8_offsets(code, var), fields, owners)
            if g:
                rows.append(f"{a:x}\t{slot}\t{g[0]}\t{g[1]:.1f}")
                n[g[0]] += 1
    if sigs_manual and Path(sigs_manual).exists():
        rows += [l.rstrip("\n") for l in open(sigs_manual, encoding="utf-8") if l.strip() and not l.startswith("#")]
    Path(out_file).write_text("\n".join(rows) + "\n", encoding="utf-8")
    return f"{len(rows)} typed slots; {dict(n.most_common())}\n"


def type_prop(fields_tsv, sigs_tsv, out_typed_dir, out_file):
    """Propagate struct types through calls in the typed view: unanimous votes only. Returns the stdout line."""
    fields, structs, has_this = {}, set(), set()
    for l in open(fields_tsv, encoding="utf-8", errors="replace"):
        p = l.rstrip("\n").split("\t")
        if len(p) >= 4 and not l.startswith("#") and p[2].startswith("ptr:"):
            fields[(p[0], p[3])] = p[2][4:]
        if not l.startswith("#"):
            structs.add(l.split("\t")[0])
    for l in open(sigs_tsv, encoding="utf-8"):
        p = l.split("\t")
        if len(p) >= 2 and p[1] == "this":
            has_this.add(int(p[0], 16))

    def typeof(expr, env):
        if expr in env:
            return env[expr]
        m = re.fullmatch(r"(\w+)->(\w+)", expr)
        if m and m.group(1) in env:
            return fields.get((env[m.group(1)], m.group(2)))
        return None

    votes = collections.defaultdict(collections.Counter)
    for f in glob.glob(str(Path(out_typed_dir) / "f_*.c")):
        code = open(f, encoding="utf-8", errors="replace").read()
        env = {v: s for s, v in re.findall(r"\b(\w+) \*(\w+)[,);]", code) if s in structs}
        for m in _CALL.finditer(code):
            callee = int(m.group(1), 16)
            args = _args_of(code, m.end())
            for k, a in enumerate(args):
                t = typeof(a, env)
                if t:
                    slot = ("this" if k == 0 else str(k)) if callee in has_this else str(k + 1)
                    votes[(callee, slot)][t] += 1
            pre = code[max(0, m.start() - 60):m.start()]
            r = re.search(r"\b(\w+) = (?:\(\w+ \*\))?$", pre)
            if r and r.group(1) in env:
                votes[(callee, "ret")][env[r.group(1)]] += 1
    rows = [f"{a:x}\t{slot}\t{next(iter(c))}\t{sum(c.values())}" for (a, slot), c in sorted(votes.items()) if len(c) == 1]
    Path(out_file).write_text("\n".join(rows) + "\n", encoding="utf-8")
    return f"{len(rows)} slots agreed; {sum(len(c) > 1 for c in votes.values())} conflicting dropped\n"


_CALL = re.compile(r"FUN_([0-9a-f]{8})(?:/\*.*?\*/)?\(")


def _args_of(code, i):
    depth, cur, out = 0, "", []
    while i < len(code):
        c = code[i]
        if c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                out.append(cur.strip())
                return [a for a in out if a]
            depth -= 1
        elif c == "," and depth == 0:
            out.append(cur.strip()); cur = ""; i += 1; continue
        cur += c
        i += 1
    return []


def fields_unknown(out_typed_dir, raw_dir, out_file, wave=None):
    """Rank unnamed fields (field_0x..) by how many typed functions touch them; writes out_file. wave=N also returns
    N fieldname task lines for fields without a named_*.tsv in raw_dir. Returns the stdout text."""
    fn, named, unk = collections.defaultdict(set), 0, 0
    for f in glob.glob(str(Path(out_typed_dir) / "f_*.c")):
        code = open(f, encoding="utf-8", errors="replace").read()
        types = {v: k for k, v in re.findall(r"(\w+) \*(this|param_\d)[,)]", code)}
        for var, fld in re.findall(r"\b(this|param_\d)->(\w+)", code):
            if fld.startswith("field_0x"):
                unk += 1
                fn[(types.get(var, "?"), fld[6:])].add(Path(f).stem[2:])
            else:
                named += 1
    rank = sorted(fn, key=lambda k: -len(fn[k]))
    with open(out_file, "w", encoding="utf-8") as o:
        o.write(f"# unnamed fields by typed functions touching them; named reads {named}, unnamed {unk}\n")
        for s, off in rank:
            o.write(f"{s}\t{off}\t{len(fn[(s, off)])} fns\t{' '.join(sorted(fn[(s, off)])[:8])}\n")
    text = f"named {named} unnamed {unk} ({100 * named // max(1, named + unk)}%)\n"
    if wave is not None:
        done = {Path(p).stem[6:].lower() for p in glob.glob(str(Path(raw_dir) / "named_*.tsv"))}
        out = [k for k in rank if k[0] != "?" and f"{k[0]}_{k[1]}".lower() not in done][:wave]
        for s, off in out:
            text += (f"Follow ~/ntw-ai-bridge/re/briefs/fieldname.md. Task: {s} {off} "
                     f"{' '.join(sorted(fn[(s, off)])[:8])}\n")
    return text


def fields_fnwave(out_typed_dir, raw_dir, pe, n, mark=None):
    """Pick the typed functions with the most unnamed fields, weighted by caller count and (mark given) by nav mark K/S, and return fieldfn.md scout
    task lines (3 functions per scout). Skips functions over 2500 bytes and ones with raw/fn_ADDR.tsv already.
    Caller counts come from the functions file the PE was opened with (its callee columns)."""
    size = {s: e - s for s, e in pe.functions()}
    callers = collections.defaultdict(set)
    for line in open(pe._functions_file, encoding="utf-8", errors="ignore"):
        p = line.split()
        if len(p) >= 2:
            for x in p[4:]:
                if ":" not in x:
                    callers[int(x, 16)].add(int(p[0], 16))
    cand = []
    for f in glob.glob(str(Path(out_typed_dir) / "f_*.c")):
        a = _fn_addr(f)
        if a is None or (Path(raw_dir) / f"fn_{a:x}.tsv").exists() or size.get(a, 0) > 2500:
            continue
        unk = len(set(re.findall(r"\b\w+->(field_0x[0-9a-f]+)", open(f, encoding="utf-8", errors="replace").read())))
        if unk:
            w = (2 if mark(a) in "KS" else 1) if mark else 1
            cand.append((unk * w * (1 + math.log1p(len(callers.get(a, ())))), a))
    pick = [a for _, a in sorted(cand, reverse=True)[:n]]
    return "".join("Follow ~/ntw-ai-bridge/re/briefs/fieldfn.md. Task: " + " ".join(f"{a:x}" for a in pick[i:i + 3]) + "\n"
                   for i in range(0, len(pick), 3))


def sigs_merge(fields_dir, sigs_vtable, sigraw_dir, sigs_prop, out_c_dir, out_file):
    """Build the sigs.tsv that DecompileTyped reads, from (best first) sigs_vtable, sigraw notes, sigs_prop, type_infer
    (Unit and Group only), an untyped-this marker for every decompiled function that reads ECX. fields_dir supplies
    raw/ and manual.tsv for the merge and sigs_manual.tsv for type_infer; the merge and type_infer runs go to a scratch
    dir. Returns the stdout text (merge summary, vtable agreement, typed-slot summary)."""
    with tempfile.TemporaryDirectory() as tmp:
        summary = merge_fields(fields_dir, tmp)
        type_infer(Path(tmp) / "fields.tsv", out_c_dir, Path(fields_dir) / "sigs_manual.tsv", Path(tmp) / "sigs.tsv")
        infer = {}
        for l in open(Path(tmp) / "sigs.tsv", encoding="utf-8"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 3 and p[2] in ("Unit", "Group"):
                infer[(int(p[0], 16), p[1])] = p[2]

    vt = {}
    for l in open(sigs_vtable, encoding="utf-8"):
        p = l.rstrip("\n").split("\t")
        if len(p) >= 3:
            vt[(int(p[0], 16), p[1])] = p[2]

    votes = collections.defaultdict(collections.Counter)
    for f in glob.glob(str(Path(sigraw_dir) / "*.tsv")):
        for l in open(f, encoding="utf-8", errors="replace"):
            p = [x.strip() for x in l.rstrip("\n").split("\t")]
            if len(p) < 4 or p[3][:1].upper() not in "HM":
                continue
            try:
                a = int(p[0].replace("0x", "").replace("FUN_", ""), 16)
            except ValueError:
                continue
            s = sname(p[2])
            slot = "this" if p[1].lower() in ("this", "ecx") else p[1]
            if s and (slot == "this" or slot.isdigit()):
                votes[(a, slot)][s] += 2 if p[3][:1].upper() == "H" else 1
    notes = {}
    for k, c in votes.items():
        top = c.most_common(2)
        if len(top) == 1 or top[0][1] > top[1][1]:
            notes[k] = top[0][0]
    # "FUN_x(unit)" in the notes often got recorded as both this and slot 1: keep only this
    for (a, slot) in [k for k in notes if k[1] == "1"]:
        if notes.get((a, "this")) == notes[(a, slot)] or vt.get((a, "this")) == notes[(a, slot)]:
            del notes[(a, slot)]
    both = [k for k in notes if k in vt]
    agree = sum(notes[k] == vt[k] for k in both)

    # functions that read ECX get an explicit (untyped) this, so callers show what they pass in ECX
    ecx = {}
    for f in Path(out_c_dir).glob("f_*.c"):
        a = _fn_addr(f)
        if a is not None and "in_ECX" in f.read_text(encoding="utf-8", errors="replace"):
            ecx[(a, "this")] = "-"
    prop = {}
    if Path(sigs_prop).exists():
        for l in open(sigs_prop, encoding="utf-8"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 3:
                prop[(int(p[0], 16), p[1])] = p[2]

    final, src = {}, {}
    for name, d in (("ecx", ecx), ("infer", infer), ("prop", prop), ("notes", notes), ("vtable", vt)):
        for k, s in d.items():
            final[k] = s
            src[k] = name
    Path(out_file).write_text("\n".join(f"{a:x}\t{slot}\t{s}" for (a, slot), s in sorted(final.items())) + "\n",
                              encoding="utf-8")
    typed = {k: v for k, v in final.items() if v != "-"}
    return (f"{summary}\nnotes vs vtable: {agree}/{len(both)} agree\n"
            f"{len(typed)} typed slots {dict(collections.Counter(src[k] for k in typed))} "
            f"{dict(collections.Counter(typed.values()).most_common(6))} "
            f"+{sum(v == '-' for v in final.values())} untyped this\n")


def _add_typed_tools_cli(p):
    def run(fn):
        def inner(a):
            print(fn(a), end="")
        return inner

    def infer(a):
        return type_infer(a.fields, a.decomp, a.manual or "", a.out)
    c = p.add_parser("infer", help="type_infer: guess struct of this/param_N from offsets (sigs.tsv rows)")
    c.add_argument("--fields", required=True, help="fields.tsv file")
    c.add_argument("--decomp", required=True, help="untyped decompile directory (f_*.c)")
    c.add_argument("--manual", help="optional sigs_manual.tsv to append")
    c.add_argument("--out", required=True, help="output sigs.tsv file")
    c.set_defaults(func=run(infer))

    def prop(a):
        return type_prop(a.fields, a.sigs, a.typed, a.out)
    c = p.add_parser("prop", help="type_prop: struct types carried through calls (sigs_prop.tsv rows)")
    c.add_argument("--fields", required=True, help="fields.tsv file")
    c.add_argument("--sigs", required=True, help="sigs.tsv file (from typed infer)")
    c.add_argument("--typed", required=True, help="typed decompile directory (f_*.c)")
    c.add_argument("--out", required=True, help="output sigs_prop.tsv file")
    c.set_defaults(func=run(prop))

    def unknown(a):
        return fields_unknown(a.typed, a.raw, a.out, a.wave)
    c = p.add_parser("unknown", help="rank unnamed fields in the typed view (unknown_top.txt)")
    c.add_argument("--typed", required=True, help="typed decompile directory (f_*.c)")
    c.add_argument("--raw", required=True, help="fields raw/ directory (named_*.tsv)")
    c.add_argument("--wave", type=int, help="also print N fieldname task lines")
    c.add_argument("--out", required=True, help="output unknown_top.txt file")
    c.set_defaults(func=run(unknown))

    def fnwave(a):
        t = T.load(a.target)
        return fields_fnwave(a.typed, a.raw, for_target(t), a.n, nav.Index(t).mark)
    c = p.add_parser("fnwave", help="fieldfn.md scout task lines for the typed functions with most unnamed fields")
    c.add_argument("--typed", required=True, help="typed decompile directory (f_*.c)")
    c.add_argument("--raw", required=True, help="fields raw/ directory (fn_*.tsv)")
    c.add_argument("--n", type=int, required=True, help="number of functions to pick")
    c.add_argument("--target", default="ntw-1.3.0", help="target for the function list (default ntw-1.3.0)")
    c.add_argument("--out", required=True, help="file to write the task lines into")
    c.set_defaults(func=lambda a: Path(a.out).write_text(fnwave(a), encoding="utf-8"))

    def sigs(a):
        return sigs_merge(a.fields, a.vtable, a.sigraw, a.prop, a.decomp, a.out)
    c = p.add_parser("sigs", help="sigs_merge: combine vtable, notes, prop, infer and ECX sources into sigs.tsv")
    c.add_argument("--fields", required=True, help="fields directory (raw/, manual.tsv, sigs_manual.tsv)")
    c.add_argument("--vtable", required=True, help="sigs_vtable.tsv")
    c.add_argument("--sigraw", required=True, help="sigraw directory")
    c.add_argument("--prop", required=True, help="sigs_prop.tsv (may be absent)")
    c.add_argument("--decomp", required=True, help="untyped decompile directory (f_*.c) for the ECX scan")
    c.add_argument("--out", required=True, help="output sigs.tsv file")
    c.set_defaults(func=run(sigs))

    def match(a):
        return field_match(a.root, a.out, a.min_types, a.pairs)
    c = p.add_parser("match", help="field_match: name unit fields by matching their values against the DB tables")
    c.add_argument("--root", required=True, help="folder with data/db and runs/chaos (the bridge layout)")
    c.add_argument("--out", required=True, help="output directory for pack_matches.tsv and pack_match.tsv")
    c.add_argument("--min-types", type=int, default=8, help="unit types a field must cover (default 8)")
    c.add_argument("--pairs", action="store_true", help="also try field = a + b, a - b, a * b, a / b")
    c.set_defaults(func=run(match))


# ---- field_match (port of ntw-ai-bridge tools/field_match.py) -----------------------------------------------------------
_FM_NICE = [0.001, 0.01, 0.1, 0.5, 2, 10, 100, 1000, math.pi / 180, 180 / math.pi, 1 / 3.6, 3.6, 1 / 60, 60, 0.25, 4, -1]


def _fm_rows(db, t, key="key"):
    with open(Path(db) / f"{t}.csv", newline="") as f:
        return {r[key]: r for r in csv.DictReader(f)}


def _fm_num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def _fm_db_values(root):
    db = Path(root) / "data/db"
    units, land, ent, proj = (_fm_rows(db, t) for t in ("units", "unit_stats_land", "battle_entities", "projectiles"))
    out = {}
    for k, r in land.items():
        d = {}
        for pre, src in (("unit.", units.get(k)), ("land.", r), ("man.", ent.get(r.get("man_entity"))),
                         ("mount.", ent.get(r.get("mount_entity"))), ("proj.", proj.get(r.get("default_missile_type")))):
            for c, v in (src or {}).items():
                x = _fm_num(v)
                if x is not None:
                    d[pre + c] = x
        out[k] = d
    return out


def _fm_load_dumps(root):
    """[(type, {tag: bytes})] for every dumped unit."""
    units = []
    for f in sorted(glob.glob(str(Path(root) / "runs/chaos/raw_seed*/unit_raw.txt"))):
        cur = None
        for line in open(f):
            if line.startswith("UNIT "):
                cur = (line.split()[2], {})
                units.append(cur)
            elif line.startswith("A ") and cur:
                _, tag, _, _, hx = line.split()
                cur[1][tag] = bytes.fromhex(hx)
    return units


def _fm_close(a, b):
    return abs(a - b) <= 1e-4 * max(1.0, abs(a), abs(b))


def _fm_key(x):
    return round(x, 3)


def field_match(root, out_dir, min_types=8, pairs=False):
    """Name game-object fields by matching their values against the DB tables (see the module doc of the old tool).

    root: folder with data/db/*.csv and runs/chaos/raw_seed*/unit_raw.txt. Writes pack_matches.tsv (all UNVERIFIED
    matches) and pack_match.tsv (fields facts for the typed view) into out_dir. Returns the summary text.
    """
    db, dumps = _fm_db_values(root), _fm_load_dumps(root)
    types = sorted({t for t, _ in dumps if t in db})
    head = f"{len(dumps)} units, {len(types)} types with DB rows\n"
    # field values per type; None when two units of the type disagree (battle state, not a stat)
    fields = collections.defaultdict(dict)
    for t, areas in dumps:
        if t not in db:
            continue
        for tag, b in areas.items():
            for off in range(0, len(b) - 3, 4):
                for kind, v in (("i32", struct.unpack_from("<i", b, off)[0]), ("f32", struct.unpack_from("<f", b, off)[0])):
                    if kind == "f32" and not (math.isfinite(v) and (v == 0 or 1e-6 < abs(v) < 1e7)):
                        continue
                    if kind == "i32" and not -100000 < v < 100000:
                        continue
                    f = fields[(tag, off, kind)]
                    if t in f and f[t] is not None and not _fm_close(f[t], v):
                        f[t] = None
                    elif t not in f:
                        f[t] = float(v)
    cols = sorted({c for t in types for c in db[t]})
    out, n_cand = [], 0
    for (tag, off, kind), f in fields.items():
        vals = {t: v for t, v in f.items() if v is not None}
        if len(vals) < min_types or len(vals) < 0.8 * len(f) or len({_fm_key(v) for v in vals.values()}) < 3:
            continue
        n_cand += 1
        ts = sorted(vals)
        hits = []
        for c in cols:
            pts = [(vals[t], db[t][c]) for t in ts if c in db[t]]
            if len(pts) < min_types or len({_fm_key(y) for _, y in pts}) < 3:
                continue
            if all(_fm_close(x, y) for x, y in pts):
                hits.append(("single", c, len(pts)))
                continue
            k = next((x / y for x, y in pts if y), None)
            k = next((n for n in _FM_NICE if k and _fm_close(k, n)), None)
            if k and len({_fm_key(v) for v in vals.values()}) >= 4 and all(_fm_close(x, k * y) for x, y in pts):
                hits.append((f"scaled {k:.6g}", c, len(pts)))
        if not hits and pairs:
            t0, x0 = ts[0], vals[ts[0]]
            idx = collections.defaultdict(list)       # column value for the first type -> columns
            for c, y in db[t0].items():
                idx[_fm_key(y)].append(c)
            for ca, ya in db[t0].items():
                for op, want in (("+", x0 - ya), ("-", ya - x0), ("*", x0 / ya if ya else None), ("/", ya / x0 if x0 else None)):
                    if want is None:
                        continue
                    for cb in idx.get(_fm_key(want), []):
                        if cb == ca or (op in "+*" and cb < ca):
                            continue
                        g = {"+": lambda p, q: p + q, "-": lambda p, q: p - q, "*": lambda p, q: p * q,
                             "/": lambda p, q: p / q if q else math.nan}[op]
                        pts = [(vals[t], g(db[t][ca], db[t][cb])) for t in ts if ca in db[t] and cb in db[t]]
                        if min(len({_fm_key(db[t][c]) for t in ts if ca in db[t] and cb in db[t]}) for c in (ca, cb)) < 3:
                            continue        # a near-constant column (hit_points 1) makes x * 1 look like a pair
                        if len(pts) >= min_types and len({_fm_key(y) for _, y in pts}) >= 3 and all(_fm_close(x, y) for x, y in pts):
                            hits.append((f"pair {op}", f"{ca} {op} {cb}", len(pts)))
        for how, what, n in hits:
            out.append((tag, f"0x{off:x}", kind, how, what, n, len({_fm_key(v) for v in vals.values()})))
    out.sort(key=lambda r: (-r[5], r[0], int(r[1], 16)))
    dst = Path(out_dir)
    dst.mkdir(parents=True, exist_ok=True)
    with open(dst / "pack_matches.tsv", "w") as f:
        f.write("# UNVERIFIED candidates from tools/field_match.py: AREA OFFSET TYPE MATCH COLUMN(S) TYPES DISTINCT_VALUES\n"
                "# areas: u Unit, g group, s0 first soldier, pN object at Unit+N, qN object at Soldier+N\n")
        f.writelines("\t".join(map(str, r)) + "\n" for r in out)
    # Unit / group / soldier matches as field facts for tools/fields_merge.py (typed view). H when one column matches
    # one offset over many varied types; M when the column matches several offsets (a live count that still equals
    # its start value 5 s in, e.g. men alive) or the evidence is thin.
    struct_of = {"u": "unit", "g": "group", "s0": "soldier"}
    # a Unit pointer whose target's matches all come from one table is a pointer to that table's record
    rec = {"man": "other:entity_record", "mount": "other:entity_record", "proj": "other:projectile_record",
           "unit": "other:unit_type"}
    facts, via = [], collections.defaultdict(set)
    for r in out:
        if r[0][0] == "p" and not r[3].startswith("pair"):
            via[r[0]].add(r[4].split(".")[0])
    for tag, pres in sorted(via.items()):
        if len(pres) == 1 and next(iter(pres)) in rec:
            pre = next(iter(pres))
            struct_of[tag] = rec[pre]
            facts.append(f"unit\t0x{int(tag[1:], 16):03x}\tptr:{rec[pre]}\t{pre}_record\tH\ttools/field_match.py\t"
                         f"target fields equal {pre}.* DB columns\n")
    per_col = collections.Counter((r[0], r[4]) for r in out if r[0] in struct_of)
    for tag, off, kind, how, what, n, nd in out:
        if tag not in struct_of or how.startswith("pair"):
            continue
        conf = "H" if per_col[(tag, what)] == 1 and n >= 15 and nd >= 4 and how == "single" else "M"
        col = what.split(".")[1] if struct_of[tag].startswith("other:") else what.replace(".", "_")   # records: one name
        name = "db_" + col + ("" if how == "single" else "_x" + how.split()[1])
        facts.append(f"{struct_of[tag]}\t0x{int(off, 16):03x}\t{'float' if kind == 'f32' else 'int'}\t{name}\t{conf}\t"
                     f"tools/field_match.py\tequals {what}{'' if how == 'single' else ' ' + how} in {n} unit types\n")
    (dst / "pack_match.tsv").write_text("".join(facts), encoding="utf-8")
    return (head + f"{n_cand} candidate fields, {len(out)} matches -> pack_matches.tsv; "
            f"{len(facts)} facts -> pack_match.tsv\n")
