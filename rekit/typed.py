"""Typed field layout: merge scout field harvests into one fields.tsv (port of ntw-ai-bridge tools/fields_merge.py).

    from rekit.typed import merge_fields
    merge_fields(fields_dir, out_dir) -> summary line       # reads fields_dir/raw/*.tsv and fields_dir/manual.tsv

    rk typed merge-fields --out DIR [--fields DIR]          # --fields defaults to the target's data.fields

Per (struct, offset) the best fact wins: manual > conf H > M > L, then DLL sources over notes over sim, then most
sources. Overlaps (a vec3 over a float) keep the better fact. L-only names get a _q suffix (UNVERIFIED guesses; so
are M meanings). Writes fields.tsv, conflicts.txt and verified.txt into out_dir.
"""
import collections
import glob
import re
from pathlib import Path

from . import target as T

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
