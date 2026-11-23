"""Function-call judge: a Python kernel against the real function, on generated cases or snapshot rows.

    rk -t eu5-1.4.9 judge fn 14819b1a0 k_pow.py [--cases N] [--seed S] [--rows CASEFILE] [--json OUT]

A kernel file declares what the function reads and writes, then computes the outputs from the same memory:

    from lib import *                                   # fixed point helpers and the specs below
    ARGS = [Out(8), Block(I64(1, 16 << 30)), Block(I64(-4 << 30, 4 << 30))]   # rcx, rdx, r8, r9, then the stack
    DEFINES = {0x14fb82440: I64(-20000, 120000)}        # image globals the function reads (qword unless I32/U8)
    VALUES = {"cost": Table(21, 0, 500000)}             # per-case values that only the kernel and stubs see (a.v)
    STUBS = {0x14286fb50: lambda x, a: ...}             # callees replaced by `ret` (result, if not None, to rax)
    OUT = [Mem(0)]                                      # Ret(bits), Mem(at, size, nowrite=True)
    MIN_DISTINCT = 50                                   # fewer distinct outputs over the cases: WEAK
    def run(x, a): return [pow_fx(x.q(a.args[1]), x.q(a.args[2]))]

run(x, a) gets a fresh emulator over the case's memory before the call and a.args (also a.rcx .. a.r9 and a.v).
It returns one value per OUT entry; None says "the function wrote nothing there" (Mem with nowrite: the bytes
after the real call equal the bytes before it; generated Out buffers start as 0xcc so a real write shows).

Generated cases: case i is built from random.Random(f"{seed}:{i}") on the Image backend, twice (the real call
and the kernel each get their own emulator over identical memory). Int specs hit their edges (lo, hi and the
engine boundaries in BOUNDS inside the range) about one time in eight. A spec may be any callable c -> value
(c.rnd, c.x, c.v, c.alloc, c.code).
Snapshot rows (mode "fn", keys fn, rcx, rdx, r8, r9, rsp, stk, base, teb, pages): the same kernel, no
DEFINES/VALUES/STUBS (the memory is the game's), arguments from the registers and the stack at rsp+0x28.

Verdicts (the core judge's format, plus distinct, min_distinct, invalid, requested, min_valid):
    PASS           every case matches, the outputs took at least MIN_DISTINCT distinct values, and the valid cases
                   are at least MIN_VALID (default 30, a kernel may set it) and MIN_SHARE (25%) of those requested
    WEAK           every case matches but too few distinct outputs or too few valid cases (thin evidence)
    missing_input  no mismatch, but the real code read memory the case did not provide
    FAIL           a mismatch, a kernel error, or a real-call error
A generated case on which the real call cannot complete is not a case: it is counted in `invalid` (with one
example per reason in invalid_why) and left out of n. The reasons: no_return (NoReturn: a loop, or a jump into
generated data), bad_pointer (it read outside the case memory: a random int used as a pointer), ran_data (it
executed generated data). When every case is invalid the verdict is missing_input: declare more of the layout.
"""
import random
import struct
import traceback


SENT = 0xcc


# ---- case variation (shared with judge run --perturb) --------------------------------------------------------------
# Engine boundaries: 1.0 in 1e5 and 2^30, the 1e5 multiply guard (0xb504f333) and the 1e5 -> 2^30 saturation edges.
BOUNDS = (0, 1, -1, 100000, -100000, 1 << 30, -(1 << 30), 0xb504f333, 0xb504f334, -0xb504f333, -0xb504f334,
          0x30d3fffffffff, -0x30d3fffffffff, 0x30d4000000000, -0x30d4000000000)


def edge_values(lo, hi):
    """lo, hi and the engine boundaries inside [lo, hi]."""
    return [v for v in (lo, hi) + BOUNDS if lo <= v <= hi]


def vary(rnd, v, size=8):
    """A variant of the int v (signed, `size` bytes): a boundary, a small step, a sign flip, a scale, or a random
    value of v's magnitude. One routine for generated edges and for perturbed snapshot inputs."""
    bits = 8 * size
    lo, hi = -(1 << bits - 1), (1 << bits - 1) - 1
    if size == 1:
        return rnd.choice((0, 1, 2, rnd.randint(0, 255), v ^ 1))
    m = abs(v) * 4 + 100000
    w = rnd.choice((
        lambda: rnd.choice(edge_values(lo, hi)),
        lambda: v + rnd.choice((1, -1)),
        lambda: -v,
        lambda: v * 2,
        lambda: v // 2,
        lambda: rnd.randint(-m, m),
        lambda: rnd.randint(-m, m),
        lambda: rnd.randint(lo, hi)))()
    return max(lo, min(hi, w))


def invalid_reason(x, ex):
    """(class, reason) when a real call cannot finish on the case memory, else None: no_return (NoReturn: a loop
    or a jump into data), bad_pointer (it read memory the case does not have), ran_data (it executed data)."""
    from ..emu import NoReturn
    if isinstance(ex, NoReturn):
        return "no_return", f"real call {ex}"
    if x.missing:
        return "bad_pointer", f"real code read {', '.join(hex(m) for m in x.missing[:3])} (outside the case memory)"
    ip = x.u.reg_read(x.R_IP)
    if not x.in_image(ip) and ip != x.ret:
        return "ran_data", f"real call ran data at {ip:#x}: {str(ex)[:80]}"
    return None


# ---- specs ---------------------------------------------------------------------------------------------------------
class Int:
    fmt = "<q"
    size = 8

    def __init__(self, lo, hi, edges=True):
        self.lo, self.hi, self.edges = lo, hi, edges

    def __call__(self, c):
        r = c.rnd
        if self.edges and r.random() < 0.125:
            return r.choice(edge_values(self.lo, self.hi))
        return r.randint(self.lo, self.hi)


class I64(Int):
    pass


class I32(Int):
    fmt, size = "<i", 4


class U8(Int):
    fmt, size = "<B", 1


class Pick:
    """One of the given values or specs (weights optional)."""

    def __init__(self, *opts, weights=None):
        self.opts, self.weights = opts, weights

    def __call__(self, c):
        return c.make(c.rnd.choices(self.opts, self.weights)[0])


class Table:
    """A list of n ints in [lo, hi] (sorted when sort is True, or with probability sort when it is a float)."""

    def __init__(self, n, lo, hi, sort=False):
        self.n, self.lo, self.hi, self.sort = n, lo, hi, sort

    def __call__(self, c):
        xs = [c.rnd.randint(self.lo, self.hi) for _ in range(self.n)]
        s = self.sort if isinstance(self.sort, bool) else c.rnd.random() < self.sort
        return sorted(xs) if s else xs


class Block:
    """A pointer to fresh zeroed memory. Fields: specs or values as consecutive qwords, or {offset: spec}."""

    def __init__(self, *fields, size=0, fill=0):
        self.fields = fields[0] if len(fields) == 1 and isinstance(fields[0], dict) else dict(
            (8 * i, f) for i, f in enumerate(fields))
        self.size, self.fill = size, fill

    def __call__(self, c):
        n = max([self.size, 8] + [o + _width(f) for o, f in self.fields.items()])
        p = c.x.alloc(n)
        if self.fill:
            c.x.write(p, bytes([self.fill]) * n)
        for o, f in sorted(self.fields.items()):
            c.put(p + o, f)
        return p


class Out(Block):
    """An output buffer of n bytes filled with 0xcc (so Mem can tell a write from none)."""

    def __init__(self, n=8, fill=SENT):
        super().__init__(size=n, fill=fill)


class Code:
    """A pointer to these code bytes in scratch memory (a vtable slot or callback the case supplies)."""

    def __init__(self, data):
        self.data = data

    def __call__(self, c):
        return c.code(self.data)


class Ref:
    """The VALUES entry of this name (to share one object between several pointers)."""

    def __init__(self, name):
        self.name = name

    def __call__(self, c):
        return c.v[self.name]


def _width(f):
    """Bytes a spec takes in memory: its int width, else a qword (a pointer or a plain value)."""
    return f.size if isinstance(f, Int) else 8


# ---- outputs -------------------------------------------------------------------------------------------------------
class Ret:
    """The return value, the low `bits` of rax, signed."""

    def __init__(self, bits=64):
        self.bits = bits

    def where(self, x, a):
        return None

    def read(self, x, before, ret):
        return _signed(ret, self.bits)


class Mem:
    """size bytes (signed little-endian int) at an argument (its index) plus off, or at at(x, a) (a callable).
    nowrite=True: None when the real call left those bytes as they were."""

    def __init__(self, at=0, size=8, off=0, nowrite=True, signed=True):
        self.at, self.size, self.off, self.nowrite, self.signed = at, size, off, nowrite, signed

    def where(self, x, a):
        base = self.at(x, a) if callable(self.at) else a.args[self.at]
        p = base + self.off
        return p, x.read(p, self.size)

    def read(self, x, before, ret):
        p, old = before
        new = x.read(p, self.size)
        if self.nowrite and new == old:
            return None
        return int.from_bytes(new, "little", signed=self.signed)


def _signed(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def _norm(v, o):
    if v is None:
        return None
    bits = o.bits if isinstance(o, Ret) else 8 * o.size
    return _signed(int(v), bits) if getattr(o, "signed", True) else int(v) & ((1 << bits) - 1)


# ---- cases ---------------------------------------------------------------------------------------------------------
class Args:
    """a.args, a.rcx .. a.r9, a.v (VALUES), and the kernel's NAMES for the arguments in order (a.obj, a.param3)."""
    def __init__(self, args, v=None, names=()):
        self.args = list(args)
        self.v = v or {}
        for r, val in zip(("rcx", "rdx", "r8", "r9"), self.args):
            setattr(self, r, val)
        for n, val in zip(names, self.args):
            setattr(self, n, val)


# Thin evidence: a PASS needs at least MIN_VALID judged cases and MIN_SHARE of the requested ones, else WEAK.
MIN_VALID, MIN_SHARE = 30, 0.25


def thin(valid, requested, min_valid=MIN_VALID, min_share=MIN_SHARE):
    """True when valid judged cases are too few to back a PASS (see MIN_VALID, MIN_SHARE)."""
    return valid < min_valid or valid < min_share * requested


class Ctx:
    """What a callable spec gets: rnd, x (the emulator), v (VALUES so far), alloc, code, make, put."""

    def __init__(self, x, rnd):
        self.x, self.rnd, self.v = x, rnd, {}
        self.alloc = x.alloc

    def make(self, spec):
        return spec(self) if callable(spec) else spec

    def put(self, addr, spec):
        v = self.make(spec)
        if isinstance(v, (bytes, bytearray)):
            self.x.write(addr, v)
        else:
            fmt = getattr(spec, "fmt", "<q")
            self.x.write(addr, struct.pack(fmt.replace("q", "Q").replace("i", "I"), v & ((1 << 8 * _width(spec)) - 1)))

    def code(self, data):
        p = self.x.alloc(len(data))
        self.x.write(p, data)
        return p


def _install_stubs(x, k, a):
    for va, f in getattr(k, "STUBS", {}).items():
        x.stub(va, (lambda e, f=f: f(e, a)) if callable(f) else (lambda e, f=f: f))


def generated(k, pe, seed, i, record=False):
    """One generated case: (x, a) on a fresh Image emulator; same (seed, i) gives the same memory."""
    from ..emu import Emulator, Image
    x = Emulator(Image(pe), record=record)
    c = Ctx(x, random.Random(f"{seed}:{i}"))
    for va, spec in getattr(k, "DEFINES", {}).items():
        c.put(x.g(va), spec)
    for name, spec in getattr(k, "VALUES", {}).items():
        c.v[name] = c.make(spec)
    a = Args([c.make(s) for s in k.ARGS], c.v, getattr(k, "NAMES", ()))
    _install_stubs(x, k, a)
    return x, a


def _scratch(x, pg):
    return any(lo <= pg < lo + n for lo, n in ((x.stack, x.stack_sz), (x.heap, x.heap_sz), (x.ret, 4 * 0x1000)))


def from_row(k, pe, r):
    """(x, a) for a snapshot row: the Frozen backend, args from rcx..r9 and the stack at rsp+0x28. Saved pages
    inside the emulator's own scratch regions (rows made by case_row) are written in directly."""
    from ..emu import Emulator, Frozen
    fz = Frozen.from_case(pe, r)
    x = Emulator(fz, tid=r.get("tid"))
    for pg, d in fz.pages.items():
        if _scratch(x, pg):
            x.write(pg, d)
    regs = [int(r[n], 0) for n in ("rcx", "rdx", "r8", "r9") if n in r]
    stk = bytes.fromhex(r.get("stk", ""))
    more = [struct.unpack_from("<Q", stk, 0x28 + 8 * j)[0] for j in range(max(0, len(k.ARGS) - 4))]
    return x, Args([_signed(v, 64) for v in regs + more], names=getattr(k, "NAMES", ()))   # signed, as generated


def case_row(k, pe, addr, seed, i, limit=2_000_000):
    """Generated case i as a snapshot row (mode "fn", the capture format): the pages the real call read, the
    case's scratch memory and the TEB, all as they were before the call. Shows that a kernel runs unchanged on
    snapshot rows; also a way to keep a generated case."""
    from ..emu import encode_pages
    PAGE = 0x1000
    x, a = generated(k, pe, seed, i, record=True)
    want = set(x.record)
    try:
        x.call(addr, *a.args, limit=limit)
    except Exception:
        pass
    want |= set(x.record)
    x, a = generated(k, pe, seed, i)
    pages = {p: x.read(p, PAGE) for p in sorted(want)}
    for p in list(range(x.heap, (x.brk + PAGE - 1) & ~(PAGE - 1), PAGE)) + list(range(x.ret, x.ret + 4 * PAGE, PAGE)):
        pages[p] = x.read(p, PAGE)
    sp = x.stack + x.stack_sz - 0x8000
    stk = struct.pack("<Q", x.ret) + b"\0" * 0x20 + b"".join(struct.pack("<Q", v & x.mask) for v in a.args[4:])
    r = {"mode": "fn", "fn": f"{addr:x}"[2:], "rsp": hex(sp), "stk": stk.hex(), "base": hex(x.backend.base),
         "teb": hex(x.ret + 0x2000), "pages": encode_pages(pages)}
    r.update({n: hex(v & x.mask) for n, v in zip(("rcx", "rdx", "r8", "r9"), a.args)})
    return r


# ---- judging -------------------------------------------------------------------------------------------------------
def truth(x, a, addr, outs, limit):
    """Call the real function; returns the output list (None for an unwritten nowrite Mem)."""
    before = [o.where(x, a) for o in outs]
    ret = x.call(addr, *a.args, limit=limit)
    return [o.read(x, b, ret) for o, b in zip(outs, before)]


def judge_cases(k, addr, pairs, limit=2_000_000, stop_on_fail=False, generated=False):
    """pairs yields (make_real, make_kernel) callables, each giving a fresh (x, a) over the same case memory.
    generated: a real call that cannot complete on the case memory makes the case invalid (see invalid_reason)."""
    outs = list(getattr(k, "OUT", [Ret()]))
    e = {"addr": f"{addr:x}", "n": 0, "pass": 0, "missing": 0, "invalid": 0, "errors": [], "fails": [],
         "min_distinct": getattr(k, "MIN_DISTINCT", 2)}
    seen = set()
    for i, (mk_real, mk_kern) in enumerate(pairs):
        x, a = mk_real()
        try:
            want = truth(x, a, addr, outs, limit)
        except Exception as ex:
            why = invalid_reason(x, ex) if generated else None
            if why:
                e["invalid"] += 1
                e["invalid_why"] = e.get("invalid_why") or {}
                e["invalid_why"].setdefault(why[0], f"case {i}: {why[1]}")
                continue
            e["n"] += 1
            if x.missing:
                e["missing"] += 1
                e["errors"].append(f"case {i}: missing_input (the real code read "
                                   f"{', '.join(hex(m) for m in x.missing[:3])}: declare it)")
            else:
                e["errors"].append(f"case {i}: real call: {str(ex)[:200]}")
            continue
        e["n"] += 1
        want = [_norm(v, o) for v, o in zip(want, outs)]
        xk, ak = mk_kern()
        try:
            got = k.run(xk, ak)
            got = [got] if len(outs) == 1 and not isinstance(got, (list, tuple)) else list(got)
            got = [_norm(v, o) for v, o in zip(got, outs)] + [None] * (len(outs) - len(got))
        except Exception:
            e["errors"].append(f"case {i}: kernel: " + traceback.format_exc(limit=2)[-300:])
            if stop_on_fail:
                break
            continue
        if got == want:
            e["pass"] += 1
            seen.add(tuple(want))
        else:
            if len(e["fails"]) < 3:
                e["fails"].append({"case": i, "args": [hex(v) for v in a.args], "want": want, "got": got})
            if stop_on_fail:
                break
    e["distinct"] = len(seen)
    e["requested"] = e["n"] + e["invalid"]
    e["min_valid"] = getattr(k, "MIN_VALID", MIN_VALID)
    if e["n"] and e["pass"] == e["n"]:
        weak = e["distinct"] < e["min_distinct"] or thin(e["n"], e["requested"], e["min_valid"])
        e["verdict"] = "WEAK" if weak else "PASS"
    elif e["missing"] and e["pass"] + e["missing"] == e["n"] or (not e["n"] and e["invalid"]):
        e["verdict"] = "missing_input"
    else:
        e["verdict"] = "FAIL"
    return e


def judge_generated(k, pe, addr, cases=1000, seed=0, limit=2_000_000, stop_on_fail=False):
    pairs = ((lambda i=i: generated(k, pe, seed, i), lambda i=i: generated(k, pe, seed, i)) for i in range(cases))
    return judge_cases(k, addr, pairs, limit, stop_on_fail, generated=True)


def judge_rows(k, pe, addr, rows, limit=2_000_000, stop_on_fail=False):
    pairs = ((lambda r=r: from_row(k, pe, r), lambda r=r: from_row(k, pe, r)) for r in rows)
    return judge_cases(k, addr, pairs, limit, stop_on_fail)


def py_mutants(src):
    """(description, source) one-edit mutants inside the def bodies of a Python kernel (the declarations stay):
    an int literal +-1, a comparison flipped, + and - swapped, min and max swapped."""
    import re
    lines, out = src.split("\n"), []

    def put(i, a, b, new, what):
        ln = lines[i]
        out.append((f"{what} @{i + 1}", "\n".join(lines[:i] + [ln[:a] + new + ln[b:]] + lines[i + 1:])))
    in_def = False
    for i, ln in enumerate(lines):
        if ln.strip() and not ln.startswith((" ", "\t")):
            in_def = ln.startswith("def ")
            continue
        if not in_def or ln.strip().startswith("#"):
            continue
        mask = re.sub(r"#.*", "", ln)
        mask = re.sub(r"\"[^\"]*\"|'[^']*'", lambda m: " " * len(m.group(0)), mask)
        mask = re.sub(r"call\(\s*0x[0-9a-fA-F]+", lambda m: " " * len(m.group(0)), mask)
        for m in re.finditer(r"(?<![\w.])(0x[0-9a-fA-F]+|\d+)\b(?![.\d])", mask):
            v = int(m.group(1), 0)
            for nv in (v + 1, v - 1):
                if nv >= 0:
                    t = hex(nv) if m.group(1).startswith("0x") else str(nv)
                    put(i, m.start(), m.end(), t, f"{m.group(0)} -> {t}")
        for a, b in (("<=", "<"), (">=", ">"), ("<", "<="), (">", ">="), ("==", "!="), ("!=", "==")):
            for m in re.finditer(rf"(?<![<>=!]){re.escape(a)}(?![<>=])", mask):
                put(i, m.start(), m.end(), b, f"{a} -> {b}")
        for a, b in ((" + ", " - "), (" - ", " + "), ("min(", "max("), ("max(", "min(")):
            for m in re.finditer(re.escape(a), mask):
                prev = mask[m.start() - 1] if m.start() else " "
                if a in ("min(", "max(") and (prev.isalnum() or prev in "_."):
                    continue
                put(i, m.start(), m.end(), b, f"{a.strip()} -> {b.strip()}")
    return out


def mutant_check(kernel_path, run_judge, max_n=None, timeout=30):
    """Judge every one-edit mutant of the kernel with run_judge(module) -> entry (pass stop_on_fail=True there).
    A mutant is killed when its verdict is not PASS or WEAK, or when it runs past timeout seconds (a mutant can
    turn a loop or a big-int power endless). Returns {"n", "killed", "survived": [description, ...]}."""
    import os
    import signal
    import tempfile

    def alarm(*_):
        raise TimeoutError("mutant timeout")
    from pathlib import Path
    from .core import load_kernel
    src = Path(kernel_path).read_text(encoding="utf-8")
    ms = py_mutants(src)[:max_n]
    res = {"n": len(ms), "killed": 0, "survived": []}
    with tempfile.TemporaryDirectory() as d:
        for i, (what, m) in enumerate(ms):
            f = os.path.join(d, f"m{i}_{Path(kernel_path).name}")
            Path(f).write_text(m, encoding="utf-8")
            old = signal.signal(signal.SIGALRM, alarm)
            signal.alarm(timeout)
            try:
                v = run_judge(load_kernel(f))["verdict"]
            except Exception:
                v = "FAIL"
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old)
            if v in ("PASS", "WEAK"):
                res["survived"].append(what)
            else:
                res["killed"] += 1
    return res


def line(e):
    s = (f"{e['addr']} {e['verdict']} {e['pass']}/{e['n']} distinct {e['distinct']} (min {e['min_distinct']}) "
         f"valid {e['n']}/{e['requested']} (floor {e['min_valid']}, {MIN_SHARE:.0%})")
    if e["invalid"]:
        s += f" invalid {e['invalid']} ({'; '.join(e['invalid_why'].values())[:240]})"
    if e["errors"]:
        s += f" err {e['errors'][0][:160]}"
    if e["fails"]:
        f = e["fails"][0]
        s += f" first fail case {f['case']} want {f['want']} got {f['got']}"
    return s


def add_cli(p):
    """`judge fn` under the judge command group p."""
    import json
    from pathlib import Path

    def do_fn(a):
        from .. import target as T
        from ..cli import hexaddr
        from ..pe import for_target
        from .cases import read_rows
        from .core import load_kernel
        pe = for_target(T.load(a.target))
        k = load_kernel(a.kernel)
        addr = hexaddr(a.addr)
        if a.rows:
            rows = [r for f in a.rows for r in read_rows(f)]
            e = judge_rows(k, pe, addr, rows, a.limit)
        else:
            e = judge_generated(k, pe, addr, a.cases, a.seed, a.limit)
        if a.json:
            Path(a.json).write_text(json.dumps(e, indent=1), encoding="utf-8")
        print(line(e))
        if a.mutants is not None:
            def again(m):
                if a.rows:
                    return judge_rows(m, pe, addr, rows, a.limit, stop_on_fail=True)
                return judge_generated(m, pe, addr, a.cases, a.seed, a.limit, stop_on_fail=True)
            r = mutant_check(a.kernel, again, a.mutants or None)
            print(f"mutants: {r['killed']}/{r['n']} killed" +
                  (f"; survived: {'; '.join(r['survived'][:12])}" if r["survived"] else ""))
    c = p.add_parser("fn", help="judge a kernel against the real function on generated cases (or snapshot rows)")
    c.add_argument("addr", help="function address (preferred base)")
    c.add_argument("kernel", help="kernel .py declaring ARGS, OUT, run(x, a) (see rekit/judge/fn.py)")
    c.add_argument("--cases", type=int, default=1000, help="generated cases (default 1000)")
    c.add_argument("--seed", default="0", help="case seed (case i uses Random(f'{seed}:{i}'))")
    c.add_argument("--rows", nargs="+", help="snapshot case/capture files instead of generated cases")
    c.add_argument("--limit", type=int, default=2_000_000, help="instruction limit per real call")
    c.add_argument("--json", help="also write the verdict entry here")
    c.add_argument("--mutants", type=int, nargs="?", const=0, metavar="MAX",
                   help="also judge one-edit mutants of the kernel's function bodies on the same cases (all, or MAX)")
    c.set_defaults(func=do_fn)
