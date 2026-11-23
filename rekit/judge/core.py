"""Replay judge: run a Python kernel against each saved case of a function and give one verdict.

    from rekit.judge.core import judge, load_kernels
    res = judge(rows, load_kernels(kernel_dir), pe)            # {addr: entry}

Truth for each case comes from the real function run in the T9a emulator on the case's saved pages (Frozen
backend), or with truth="recorded" from the values the capture recorded (no emulation of the real function).
The kernel always runs on its own fresh emulator over the same pages; a read outside them is missing input.
A later source (T10b recordings) supplies rows and a truth function and reuses judge() and the verdict format.

Verdict format (one per function; entry keys):
    addr, verdict, n, pass, missing, kind, capture_match, constant_p, used (callback kernels), errors, fails
    PASS           every case matches
    WEAK           every case matches, but some used p is the same in every case (n > 1), so the cases cannot
                   tell a constant from a computed value; constant_p lists those slots
    missing_input  no mismatch, but some cases read memory the real code never read (check the offset)
    FAIL           a mismatch, a kernel or truth error, or no kernel
"""
import importlib.util
import json
import sys
import traceback
from pathlib import Path

from . import kernel_lib
from .cases import case_files, read_rows
from .eu5 import USED, site

VERDICTS = ("PASS", "WEAK", "missing_input", "FAIL")


def emulator(pe, r):
    """A fresh emulator over a case row's saved pages, with its stack bytes at rsp, and the row's perturbation
    writes ([[addr, hex bytes], ...] under "writes", from rekit.judge.perturb) applied."""
    if "pages" not in r:
        raise RuntimeError("case has no saved pages (a live case needs the Live backend)")
    from ..emu import Emulator, Frozen          # unicorn loads only here: NTW replay, kloop and the bridge shims skip it
    x = Emulator(Frozen.from_case(pe, r), overlays={int(r["rsp"], 0): bytes.fromhex(r["stk"])}, tid=r.get("tid"))
    for a, b in r.get("writes", ()):
        x.write(a, bytes.fromhex(b))
    return x


def load_kernel(path):
    """Load k_<addr>.py with kernel_lib installed as its `lib` (writes no bytecode into the kernel folder)."""
    sys.modules["lib"] = kernel_lib
    spec = importlib.util.spec_from_file_location(Path(path).stem, path)
    m = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(m)
    finally:
        sys.dont_write_bytecode = keep
    return m


def load_kernels(kernel_dir):
    """{addr: path} for each k_<addr>.py; judge() loads them lazily."""
    return {p.stem[2:]: p for p in sorted(Path(kernel_dir).glob("k_*.py"))}


def emulated_truth(pe, r):
    return site(r).truth(emulator(pe, r), r)


def recorded_truth(pe, r):
    return site(r).recorded(r)


TRUTH = {"emulate": emulated_truth, "recorded": recorded_truth}


def finish(e):
    """Set constant_p and verdict on an entry whose cases have all been judged."""
    vals = e.pop("vals", [])
    used = e.get("used", USED.get(e.get("kind"), []))
    cols = list(zip(*vals)) if vals else []
    e["distinct"] = len(set(map(tuple, vals)))
    e["constant_p"] = [used[i] for i, c in enumerate(cols) if len(set(c)) == 1]
    if e["n"] and e["pass"] == e["n"]:
        e["verdict"] = "WEAK" if e["constant_p"] and e["n"] > 1 else "PASS"
    elif e["missing"] and e["pass"] + e["missing"] == e["n"]:
        e["verdict"] = "missing_input"
    else:
        e["verdict"] = "FAIL"
    return e


def judge(rows, kernels, pe, truth="emulate", only=None):
    """Judge every row; kernels is {addr: path or module}. Returns {addr: entry} (see the module doc)."""
    get_truth = TRUTH[truth] if isinstance(truth, str) else truth
    res, loaded = {}, {}
    for r in rows:
        S = site(r)
        addr = S.addr(r)
        if only and addr not in only:
            continue
        e = res.setdefault(addr, {"addr": addr, "n": 0, "pass": 0, "missing": 0, "capture_match": 0,
                                  "errors": [], "fails": [], "vals": []})
        e["n"] += 1
        try:
            kind, p, built = get_truth(pe, r)
        except Exception as ex:
            e["errors"].append("truth: " + str(ex)[:200])
            continue
        e["kind"] = kind
        used = USED.get(kind, [])
        e["capture_match"] += all(built[i] == int(r["p"][i], 0) for i in used)
        e["vals"].append([p[i] for i in used])
        if addr not in loaded:
            k = kernels.get(addr)
            try:
                loaded[addr] = load_kernel(k) if isinstance(k, (str, Path)) else k
            except Exception:
                loaded[addr] = None
                e["errors"].append("kernel load: " + traceback.format_exc(limit=2)[-300:])
        k = loaded[addr]
        if not k:
            e["errors"].append("no kernel")
            continue
        if hasattr(k, "USED"):
            used = e["used"] = list(k.USED)
            e["vals"][-1] = [p[i] for i in used]
        x = emulator(pe, r)
        a = S.Args(x, r)
        try:
            got = list(k.run(x, a))
        except Exception:
            if x.missing:
                e["missing"] += 1
                e["errors"].append("missing_input " + ",".join(hex(m) for m in x.missing[:4]) +
                                   " (the real code never read these pages: check the offset)")
            else:
                e["errors"].append("kernel: " + traceback.format_exc(limit=2)[-300:])
            continue
        if x.missing:
            e["missing"] += 1
            e["errors"].append("missing_input " + ",".join(hex(m) for m in x.missing[:4]) +
                               " (the real code never read these pages: check the offset)")
            continue
        if all(i < len(got) and got[i] == p[i] for i in used):
            e["pass"] += 1
        elif len(e["fails"]) < 3:
            e["fails"].append({"s": hex(getattr(a, "s", a.obj)), "want": [p[i] for i in used],
                               "got": got[:len(used)]})
    return {a: finish(e) for a, e in sorted(res.items())}


def line(e):
    """One text line per function."""
    s = f"{e['addr']} {e['verdict']} {e['pass']}/{e['n']} kind {e.get('kind')} capture_match {e['capture_match']}/{e['n']}"
    if e["verdict"] == "WEAK":
        s += f" constant p{e['constant_p']}"
    if e["errors"]:
        s += f" err {e['errors'][0][:160]}"
    return s


def run_cases(cases_dir, kernel_dir, pe, addr=None, truth="emulate"):
    rows = (r for f in case_files(cases_dir, addr) for r in read_rows(f))
    return judge(rows, load_kernels(kernel_dir), pe, truth=truth)


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from .. import target as T
    from ..pe import for_target
    from .cases import split

    p = sub.add_parser("judge", help="snapshot case files and the replay judge").add_subparsers(dest="cmd",
                                                                                               required=True)

    def cases_dir(a):
        d = a.cases or T.load(a.target).data_path("cases")
        if not d:
            raise SystemExit("no cases folder: pass --cases or set [data] cases in the target")
        return d

    def do_split(a):
        for addr, n in sorted(split(a.captures, cases_dir(a)).items()):
            print(f"{addr} {n}")
    c = p.add_parser("split", help="split capture rows into cases/<addr>.jsonl and index.json")
    c.add_argument("captures", nargs="+", help="capture jsonl files (snapshot handler output)")
    c.add_argument("--cases", help="output folder (default: the target's [data] cases)")
    c.set_defaults(func=do_split)

    def do_run(a):
        if not a.all and not a.addr:
            raise SystemExit("give ADDR or --all")
        t = T.load(a.target)
        kdir = a.kernels or t.data_path("kernels")
        if not kdir:
            raise SystemExit("no kernel folder: pass --kernels or set [data] kernels in the target")
        addr = None if a.all else a.addr.lower().removeprefix("0x")
        if a.perturb:
            from . import perturb as P
            by = {}
            for f in case_files(cases_dir(a), addr):
                by[f.stem] = list(read_rows(f))
            res = P.run(by, load_kernels(kdir), for_target(t), a.perturb, a.seed)
            if a.json:
                Path(a.json).write_text(json.dumps(res, indent=1), encoding="utf-8")
            for ad, e in res.items():
                print(P.line(ad, e))
            print(" ".join(f"{k}: {n};" for k, n in P.movement(res).items()))
            return
        res = run_cases(cases_dir(a), kdir, for_target(t), addr=addr,
                        truth="recorded" if a.recorded else "emulate")
        if a.json:
            Path(a.json).write_text(json.dumps(res, indent=1), encoding="utf-8")
        for e in res.values():
            print(line(e))
        counts = {v: sum(e["verdict"] == v for e in res.values()) for v in VERDICTS}
        print(" ".join(f"{v} {n}" for v, n in counts.items()))
    c = p.add_parser("run", help="judge kernels against their saved cases")
    c.add_argument("addr", nargs="?", help="function address as in the case file name (14xxxxxxx)")
    c.add_argument("--all", action="store_true", help="every case file")
    c.add_argument("--kernels", help="folder of k_<addr>.py kernels (default: the target's [data] kernels)")
    c.add_argument("--cases", help="case folder (default: the target's [data] cases)")
    c.add_argument("--recorded", action="store_true",
                   help="take the truth from the recorded values instead of emulating the real function")
    c.add_argument("--json", help="also write the full verdict entries here")
    c.add_argument("--perturb", type=int, metavar="N",
                   help="also judge N varied copies of each case (rekit.judge.perturb)")
    c.add_argument("--seed", default="0", help="--perturb seed")
    c.set_defaults(func=do_run)

    from .fn import add_cli as add_fn
    add_fn(p)
