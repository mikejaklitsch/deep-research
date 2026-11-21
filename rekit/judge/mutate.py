"""Mutation check: do the recorded cases catch small bugs in a passing kernel? (case strength, not kernel quality)
Port of ~/ntw-ai-bridge/tools/mutate.py (T10b-3).

    res = run(t, "80dd80", [case_dir...], max_n=60)     # {"addr", "killed", "n", "broken", "survived": [...]}
    rk mutate ADDR DIR... [--max N]

Makes one-edit mutants of the kernel source (kernels_dir/rs/src/k/k_ADDR.rs): an integer literal +1 or -1, a comparison
flipped (< <=, > >=, == !=), + and - swapped, min/max swapped, a write dropped. Each mutant is built in a scratch copy of
the crate and replayed on all cases (rekit.judge.replay.replay, in-process, with KBIN pointing at the mutant binary).
A survivor is a bug the recordings cannot see: an edge no case reached (needs a lab aimed at it) or an equivalent mutant
(harmless). The scratch copy is left in place (its target folder is large); the CLI prints its path to clear by hand.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .replay import replay

CARGO = os.path.expanduser("~/.cargo/bin/cargo")


def mutants(src):
    """(description, mutated source) pairs, one edit each; strings, comments and callee addresses are left alone."""
    lines, out = src.split("\n"), []

    def put(i, a, b, new, what):
        l = lines[i]
        out.append((f"{what} @{i + 1}", "\n".join(lines[:i] + [l[:a] + new + l[b:]] + lines[i + 1:])))

    for i, l in enumerate(lines):
        code = l.split("//")[0]
        mask = re.sub(r'"[^"]*"', lambda m: " " * len(m.group(0)), code)          # blank out path strings
        mask = re.sub(r"x\.call\(\s*0x[0-9a-fA-F]+", lambda m: " " * len(m.group(0)), mask)
        for m in re.finditer(r"\b(0x[0-9a-fA-F]+|\d+)(u32|i32|i64|u64|usize|f32|f64)?\b(?![.\d])", mask):
            if m.group(2) in ("f32", "f64") or (m.start() and mask[m.start() - 1] == "."):
                continue
            v = int(m.group(1), 0)
            for nv in (v + 1, v - 1):
                if nv >= 0:
                    t = (hex(nv) if m.group(1).startswith("0x") else str(nv)) + (m.group(2) or "")
                    put(i, m.start(), m.end(), t, f"{m.group(0)} -> {t}")
        for a, b in (("<=", "<"), (">=", ">"), ("<", "<="), (">", ">="), ("==", "!="), ("!=", "==")):
            for m in re.finditer(rf"(?<![<>=!\-]){re.escape(a)}(?![<>=])", mask):
                if mask[m.start():m.start() + 2] not in ("->", "=>"):
                    put(i, m.start(), m.end(), b, f"{a} -> {b}")
        for a, b in ((".wrapping_add(", ".wrapping_sub("), (".wrapping_sub(", ".wrapping_add("), (".min(", ".max("), (".max(", ".min(")):
            for m in re.finditer(re.escape(a), mask):
                put(i, m.start(), m.end(), b, f"{a} -> {b}")
        if re.match(r"\s*x\.wf?\(.*\);\s*$", code):
            put(i, 0, len(l), "", "drop write")
    return out


def run(t, addr, dirs, max_n=60):
    """Mutation score for addr's kernel against the case folders dirs (see the module doc)."""
    addr = addr.lower().replace("0x", "").lstrip("0")
    kdir = t.data_path("kernels_dir")
    src = (kdir / f"rs/src/k/k_{addr}.rs").read_text()
    # One reused scratch folder per kernel (no recursive delete; cargo's target/ stays warm between runs).
    tmp = Path(tempfile.gettempdir()) / "rk-mut" / addr
    tmp.mkdir(parents=True, exist_ok=True)
    shutil.copytree(kdir / "rs", tmp / "rs", ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
    for f in (tmp / "rs/src/k").glob("k_*.rs"):
        if f.name != f"k_{addr}.rs":
            f.unlink()
    env = {"KERNELS": addr, "CARGO_TARGET_DIR": str(tmp / "target"),
           "KBIN": str(tmp / "target/release/ntw_kernels"), "REPLAY_LEAD": "1"}
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    ms = mutants(src)[:max_n]
    killed, survived, broken = 0, [], 0
    try:
        for name, msrc in ms:
            (tmp / f"rs/src/k/k_{addr}.rs").write_text(msrc)
            b = subprocess.run([CARGO, "build", "--release", "-q"], cwd=tmp / "rs", env=os.environ.copy(),
                               capture_output=True, text=True)
            if b.returncode:
                broken += 1
                continue
            try:
                o = replay(t, addr, [str(d) for d in dirs], split="all", show=0)
                caught = o["pass"] != o["cases"]
            except SystemExit:           # no cases: the mutant cannot be judged, so it counts as caught (old CLI exit 1)
                caught = True
            if caught:
                killed += 1
            else:
                survived.append(name)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return {"addr": addr, "killed": killed, "n": len(ms) - broken, "broken": broken, "survived": survived,
            "scratch": str(tmp)}


# ---------------------------------------------------------------------------------------------------------------- cli

def add_cli(sub):
    from .. import target as T

    def do_mutate(a):
        t = T.load(a.target)
        recs = t.data_path("recordings")
        dirs = [d for x in a.dirs for d in x.split(",") if d]
        dirs = [d if Path(d).exists() or not recs else str(recs / Path(d).name) for d in dirs]
        r = run(t, a.addr, dirs, max_n=a.max)
        print(f"{r['addr']}: {r['killed']}/{r['n']} mutants caught" + (f" ({r['broken']} did not compile)" if r["broken"] else ""))
        for s in r["survived"]:
            print("  survived:", s)
        print("  scratch:", r["scratch"], file=sys.stderr)

    p = sub.add_parser("mutate", help="mutation check: do the recorded cases catch one-edit bugs in a kernel")
    p.add_argument("addr")
    p.add_argument("dirs", nargs="+", help="case folders (a name alone is looked up in [data] recordings)")
    p.add_argument("--max", type=int, default=60)
    p.set_defaults(func=do_mutate)
