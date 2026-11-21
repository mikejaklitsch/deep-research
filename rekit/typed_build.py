"""Typed view build and loop (port of ntw-ai-bridge tools/typed_build.sh and typed_loop.sh). Every output goes under
one --out directory; the field data (raw/, manual.tsv, sigraw/, sigs_manual.tsv) is read in place.

    from rekit.typed_build import build, loop
    build(t, out, ...) -> summary text      # fields.tsv, sigs_vtable.tsv, sigs.tsv, typed_list.txt, out_typed/f_*.c
    loop(t, out, rounds=3, name=0, ...)     # each round: type_prop, optional fieldfn scout wave, build

    rk typed-build build --out DIR [--fields DIR] [--decomp DIR] [--addrs FILE]
    rk typed-build loop --out DIR [--rounds 3] [--name 0] [--fields DIR] [--decomp DIR]

Build steps: merge fields, vtable signatures, signature merge (sigs_prop from DIR/sigs_prop.tsv when a loop wrote
one, else the fields dir's), sigs_manual.tsv appended, then one typed decompile session of every function in sigs.tsv
plus every untyped decompile (--addrs limits that list). UNVERIFIED guesses throughout, as in the typed tools.
"""
import re
from pathlib import Path

from . import ghidra, nav, waves
from . import target as T
from .pe import for_target
from .typed import (fields_fnwave, fields_unknown, load_vtable_map, merge_fields, sigs_merge, type_prop,
                    write_vtable_sigs)


def _paths(t, fields, decomp):
    return (Path(fields) if fields else t.data_path("fields"),
            Path(decomp) if decomp else t.gpath("out"))


def build(t, out, fields=None, decomp=None, only=None):
    """One typed rebuild into out. only: a set of addresses to keep in the decompile list. Returns the summary."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    fields, decomp = _paths(t, fields, decomp)
    merge_fields(fields, out)
    vt = load_vtable_map(T.ROOT / "targets" / t.name / "vtable_structs.tsv")
    write_vtable_sigs(for_target(t), vt, out / "sigs_vtable.tsv")
    prop = out / "sigs_prop.tsv" if (out / "sigs_prop.tsv").exists() else fields / "sigs_prop.tsv"
    text = sigs_merge(fields, out / "sigs_vtable.tsv", fields / "sigraw", prop, decomp, out / "sigs.tsv")
    manual = fields / "sigs_manual.tsv"
    if manual.exists():
        with open(out / "sigs.tsv", "a", encoding="utf-8") as fh:
            fh.writelines(l for l in open(manual, encoding="utf-8") if not l.startswith("#"))
    names = {l.split("\t")[0] for l in open(out / "sigs.tsv", encoding="utf-8")}
    names |= {m.group(1) for p in decomp.glob("f_*.c") if (m := re.fullmatch(r"f_([0-9a-f]*)\.c", p.name))}
    names = sorted(x for x in names if x)
    if only is not None:
        names = [x for x in names if int(x, 16) in only]
    (out / "typed_list.txt").write_text("".join(x + "\n" for x in names), encoding="utf-8")
    addrs = list(dict.fromkeys(int(x, 16) for x in names))      # f_00407740 and f_407740 are one function
    files = ghidra.decompile_typed(t, addrs, out / "fields.tsv", out / "sigs.tsv", out=out / "out_typed")
    return f"{text.rstrip().splitlines()[-1]}\n{len(files)} of {len(addrs)} functions decompiled typed\n"


def _stat(out, fields):
    return fields_unknown(out / "out_typed", fields / "raw", out / "unknown_top.txt").strip()


def _typed(out):
    return sum(1 for l in open(out / "sigs.tsv", encoding="utf-8") if not l.rstrip("\n").endswith("\t-"))


def _wave(t, out, fields, name, pe, mark):
    """Write name fieldfn tasks to out/wave_fnr.txt and run them as one scout wave; returns the wave summary line."""
    text = fields_fnwave(out / "out_typed", fields / "raw", pe, name, mark)
    (out / "wave_fnr.txt").write_text(text, encoding="utf-8")
    tasks, brief = [], None
    for l in text.splitlines():
        m = re.fullmatch(r"Follow (\S+)\. Task: (.*)", l)
        if m:
            brief = m.group(1)
            tasks.append(m.group(2))
    if not tasks:
        return "no naming tasks"
    return waves.run_wave(tasks, "haiku-scout", brief, jobs=15, timeout=600, guard=waves.known_guard(t)).splitlines()[-1]


def loop(t, out, rounds=3, name=0, fields=None, decomp=None, echo=print):
    """Grow the typed view: build, then per round type_prop, an optional naming wave (name > 0), build. One line per
    round through echo."""
    out = Path(out)
    fields_dir, _ = _paths(t, fields, decomp)
    build(t, out, fields, decomp)
    echo(f"start: {_typed(out)} typed slots, {_stat(out, fields_dir)}")
    pe = for_target(t) if name > 0 else None
    mark = nav.Index(t).mark if name > 0 else None
    for r in range(1, rounds + 1):
        p = type_prop(out / "fields.tsv", out / "sigs.tsv", out / "out_typed", out / "sigs_prop.tsv").strip()
        w = _wave(t, out, fields_dir, name, pe, mark) if name > 0 else "no naming"
        build(t, out, fields, decomp)
        echo(f"round {r}: prop {p}; {w}; {_typed(out)} typed slots, {_stat(out, fields_dir)}")


def add_cli(sub):
    p = sub.add_parser("typed-build", help="typed view: one rebuild, or the grow loop").add_subparsers(
        dest="cmd", required=True)

    def common(c):
        c.add_argument("--out", required=True, help="directory for every output (out_typed/ inside it)")
        c.add_argument("--fields", help="fields directory (default: the target's data.fields)")
        c.add_argument("--decomp", help="untyped decompile directory (default: the target's ghidra.out)")

    def c_build(a):
        only = None
        if a.addrs:
            only = {int(x.strip().removeprefix("0x"), 16) for x in open(a.addrs) if x.strip()}
        print(build(T.load(a.target), a.out, a.fields, a.decomp, only), end="")
    c = p.add_parser("build", help="merge fields, vtables, sigs, then typed decompile")
    common(c)
    c.add_argument("--addrs", help="file of hex addresses: decompile only these from the build list")
    c.set_defaults(func=c_build)

    def c_loop(a):
        loop(T.load(a.target), a.out, a.rounds, a.name, a.fields, a.decomp)
    c = p.add_parser("loop", help="rounds of type_prop (+ fieldfn naming wave) and rebuild")
    common(c)
    c.add_argument("--rounds", type=int, default=3)
    c.add_argument("--name", type=int, default=0, help="functions per round for a fieldfn naming wave (0: none)")
    c.set_defaults(func=c_loop)
