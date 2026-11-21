"""Replay recorded NTW calls (rekit.judge.rec cases) through a translated kernel and judge it. Port of
~/ntw-ai-bridge/tools/replay.py; the verdict dict is the old --json output field for field.

    out = replay(t, "7ee750", [run_dir], split="all")      # {fn, split, blocks, ..., cases, pass, fail_kinds, ...}
    verdict(out)                                           # PASS / missing_input / FAIL (T10a's finish())
    rk replay ADDR CASES... [--split dev|held|all] [--show N] [--json]

The kernel is any program ([data] kernels_dir/registry.tsv: addr<TAB>ret<TAB>command; command "rs" = the Rust
kernels binary, $KBIN or kernels_dir/rs/target/release/ntw_kernels, given the addr) that reads case lines on stdin and
writes one result line per case:
  {"id", "ret": int|float|null, "writes": {hex addr: u32}, "final": {hex addr: u32|null for every mem_out address},
   "calls": [{"fn", "args": [u32...]}], "missing": [hex addr | "call:fn"], "error": str|null,
   "pre": [{"a", "fn", "game", "kernel"}: a byte the kernel wrote differs from the game's memory just before a call]}
ret type (registry): void | bool | u8 | i32 | u32 | f32 | f64. Rules:
  ints and bools exact (bool and u8 compare the low byte of eax; rk retwidth tells which functions return a u8);
  f32/f64 against x87 st0 rounded to the type, within ULP (f32 4, f64 64; registry column 4 overrides); writes: every
  O path the game changed must be written with the same value (f32 by ULP; stack addresses are skipped), and the
  kernel's final memory must match the game's exit memory at every recorded address; calls: the kernel's calls to
  recorded functions must match the recorded callees in order and args; writes before a call (rec v6): what the
  kernel wrote must match the game's memory just before each call (same type rules).
A case where the kernel asked for an input the recording lacks is "missing input" (spec gap, not a wrong answer).
A call the recording has no callee entry for is "missing_call" when the recorder lost it (see missed_call), else "calls".
Split: cases are dev or held out by a hash of (tid, id); the translator only ever sees dev failures (the CLI needs
REPLAY_LEAD=1 in the environment for --split held/all). The CLI exits 0 only if every case in the split passes.
"""
import collections
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
from pathlib import Path

from .core import finish

REPLAY_MEM = 4 << 30   # bytes of address space per CLI replay (UNVERIFIED size; normal replays use well under 1 GB)
NARROW = {"char": 0xFF, "byte": 0xFF, "bool": 0xFF, "undefined1": 0xFF, "uchar": 0xFF,
          "short": 0xFFFF, "ushort": 0xFFFF, "undefined2": 0xFFFF, "word": 0xFFFF, "wchar_t": 0xFFFF}


class Ctx:
    """Per-target paths and caches: kernels folder, decompile folder, library ranges."""

    def __init__(self, t):
        self.kdir = t.data_path("kernels_dir")
        if not self.kdir:
            raise SystemExit("no kernels folder: set [data] kernels_dir in the target")
        self.out = t.gpath("out")
        self.lib = [tuple(r) for r in t.data.get("lib_ranges", [])]
        self.arity = {}

    def registry(self):
        r, reg = {}, self.kdir / "registry.tsv"
        if reg.exists():
            for l in open(reg):
                p = l.rstrip("\n").split("\t")
                if len(p) >= 3 and not l.startswith("#"):
                    r[p[0].lower().lstrip("0")] = {"ret": p[1], "cmd": p[2],
                                                    "ulp": int(p[3]) if len(p) > 3 and p[3] else None}
        return r

    def decomp(self, fn):
        """Raw Ghidra C of function fn, "" when there is none (reads [ghidra] out; never starts Ghidra)."""
        if not self.out:
            return ""
        f = self.out / f"f_{fn}.c"
        if not f.exists():
            f = f.with_name(f"f_{int(fn, 16):08x}.c")
        return f.read_text(errors="replace") if f.exists() else ""

    def is_lib(self, fn):
        """CRT / library code (and anything outside the exe): kernels compute these inline, so they are not judged."""
        if fn is None or str(fn).startswith("ext:"):
            return True
        f = int(str(fn), 16)
        return any(lo <= f < hi for lo, hi in self.lib) or f >= 0xFFFFFFFF

    def arity_of(self, fn):
        """Bit masks for the args a callee reads, from its Ghidra signature: one per param (char/undefined1 0xFF,
        short 0xFFFF: the caller pushes a full dword whose upper bytes are leftovers). None when there is no
        decompile. The recorder keeps six stack words for every call, so a kernel that passed more args than the
        callee takes was judged against leftover stack, and a byte arg against the pushed dword (81b7d0 -> 81b810)."""
        fn = str(fn).lower().lstrip("0")
        if fn not in self.arity:
            txt = self.decomp(fn)
            m = None
            if txt:
                i = txt.find("FUN_" + f"{int(fn, 16):08x}")
                j = txt.find("(", i) if i >= 0 else -1
                if j >= 0:
                    depth, k = 0, j
                    while k < len(txt):
                        depth += {"(": 1, ")": -1}.get(txt[k], 0)
                        if depth == 0:
                            break
                        k += 1
                    ps = txt[j + 1:k].strip()
                    ps = [] if ps in ("", "void") else [p.strip() for p in ps.split(",")]
                    m = [0xFFFFFFFF if "*" in p else NARROW.get(p.split()[0] if p.split() else "", 0xFFFFFFFF)
                         for p in ps]
            self.arity[fn] = m
        return self.arity[fn]

    def missed_call(self, c, r, fn, addr):
        """Kind for a call the kernel made that the recording has no callee entry for. "missing_call" (the recorder
        or spec lost it) when the game's callees never name fn and the decompile calls fn by name, or the kernel had
        used up every recorded callee and the decompile calls through a pointer (a tail jump). Otherwise the
        kernel's call sequence is wrong ("calls"). UNVERIFIED split: a kernel calling a wrong pointer after the last
        recorded callee counts as missing_call."""
        if any(str(d.get("fn", "")).lstrip("0") == fn for d in c.get("callees") or []):
            return "calls", f"kernel calls {fn} where the game did not (out of order or an extra call)"
        dec = self.decomp(addr)
        # under ASLR the harness may name a called Ghidra address by its runtime reading: try that address too
        alt = (int(fn, 16) - 0x400000 + (c.get("image_base") or 0x400000)) & 0xFFFFFFFF
        if not dec or f"FUN_{int(fn, 16):08x}" in dec or f"FUN_{alt:08x}" in dec:
            return "missing_call", f"call:{fn} (the decompile calls it; no callee entry in the recording)"
        nrec = sum(not self.is_lib(d["fn"]) for d in c.get("callees") or [])
        nker = sum(not self.is_lib(str(d.get("fn"))) for d in (r.get("calls") or [])[:-1])
        if nker >= nrec and ("Treating indirect jump as call" in dec or "(code **)" in dec or "(*(code *)" in dec):
            return "missing_call", f"call:{fn} (a call through a pointer past the last recorded callee)"
        return "calls", f"kernel calls {fn}, which the recording never shows (a wrong pointer?)"


def held(c):
    return hashlib.md5(f"{c.get('tid')}:{c.get('rid', c['id'])}".encode()).digest()[0] < 52   # ~20%


def f32_bits(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def ulp32(a, b):
    if math.isnan(a) or math.isnan(b):
        return 0 if math.isnan(a) and math.isnan(b) else 1 << 31
    ia, ib = (struct.unpack("<i", struct.pack("<f", v))[0] for v in (a, b))
    ia, ib = (x if x >= 0 else -(1 << 31) - x for x in (ia, ib))
    return abs(ia - ib)


def ulp64(a, b):
    if math.isnan(a) or math.isnan(b):
        return 0 if math.isnan(a) and math.isnan(b) else 1 << 63
    ia, ib = (struct.unpack("<q", struct.pack("<d", v))[0] for v in (a, b))
    ia, ib = (x if x >= 0 else -(1 << 63) - x for x in (ia, ib))
    return abs(ia - ib)


def as_f32(u):
    return struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]


def path_types(spec):
    t, cur = {}, None
    for l in open(spec):
        p = l.split()
        if p and p[0] == "F":
            cur = p[1].lower().lstrip("0")
        elif p and p[0] in ("I", "O") and len(p) > 2:
            t[(cur, p[1])] = p[2]
    return t


def stack(c, a):
    """The function's own frame: its locals, return address and arg slots, dead after it returns. The caller's
    frame above is live (objects there are real outputs)."""
    esp = c.get("esp") or 0
    return esp and esp - 0x10000 <= a < esp + 4 + 4 * len(c.get("args") or [])


def suggest(c, addr):
    """A recorder path that would read address addr: through a known pointer, the stack frame, a callee's return,
    or a global. Feeds spec repair."""
    if addr.startswith("call:"):
        return addr
    if "/" in addr:   # probe mode 2: a read through a made-up pointer, "<parent read>/<offset>"
        head, rest = addr.split("/", 1)
        p = suggest(c, head)
        return p if p.startswith("?") else "|".join(f"{q}/{rest}" for q in p.split("|"))
    a = int(addr, 16)
    esp, base = c.get("esp") or 0, c.get("image_base") or 0x400000
    if esp and esp - 0x10000 <= a < esp + 0x100:
        return f"sp/{(a - esp) & 0xFFFFFFFF:x}"
    best = None
    for p, v in (list((c.get("in") or {}).items()) + [("ecx", c.get("ecx"))]
                 + [(f"a{k}", v) for k, v in enumerate(c.get("args") or [])]):
        if v and 0 <= a - v < 0x8000 and (best is None or a - v < best[1]):   # game objects run past 0x2900
            best = (p, a - v)
    entry = best
    for d in c.get("callees") or []:
        v = d.get("eax")
        if v and 0 <= a - v < 0x8000 and (best is None or a - v < best[1]):
            best = ("eax", a - v)
        # a pointer a callee left in memory the R lines read (e.g. a list node it stored in a stack local)
        for p, v in (d.get("post") or {}).items():
            if v and 0 <= a - v < 0x8000 and (best is None or a - v < best[1]):
                best = (p, a - v)
    if best:
        # a callee's return or post value can be the entry object itself: name the entry path too
        alt = f"|{entry[0]}/{entry[1]:x}" if entry and entry != best else ""
        return f"{best[0]}/{best[1]:x}{alt}"
    return f"g{a - base + 0x400000:x}/0" if base <= a < base + 0x1000000 else f"?{addr}"


def judge(x, c, r, ret, ulp, addr=""):
    """List of (kind, detail) problems for one case; empty = pass. x is the Ctx."""
    if r is None:
        return [("no_result", "")]
    if r.get("error"):
        return [("kernel_error", r["error"][:200])]
    if r.get("missing") and all(str(m).startswith("call:") for m in r["missing"]):
        return [x.missed_call(c, r, str(r["missing"][0])[5:].lstrip("0"), addr)]
    if r.get("missing"):
        return [("missing_input", " ".join(f"{m}={suggest(c, m)}" for m in r["missing"][:5]))]
    bad = []
    if not c.get("complete"):
        return [("incomplete_case", "")]
    if ret in ("bool", "u8"):
        if (int(r["ret"] or 0) & 0xFF) != (c["eax"] & 0xFF):
            bad.append(("ret", f"game {c['eax'] & 0xFF} kernel {r['ret']}"))
    elif ret in ("i32", "u32"):
        if r["ret"] is None or (int(r["ret"]) & 0xFFFFFFFF) != c["eax"]:
            bad.append(("ret", f"game {c['eax']} kernel {r['ret']}"))
    elif ret in ("f32", "f64"):
        g, k = c.get("st0"), r.get("ret")
        if g is None or k is None:
            bad.append(("ret", f"game st0 {g} kernel {k}"))
        else:
            d = ulp32(as_f32(f32_bits(g)) if abs(g) < 3.4e38 else g, float(k)) if ret == "f32" else ulp64(g, float(k))
            if d > ulp:
                bad.append(("ret", f"game {g!r} kernel {k!r} ({d} ulp)"))
    fin, wr, types = r.get("final") or {}, r.get("writes") or {}, c.get("mem_types") or {}
    for a, exp in (c.get("mem_out") or {}).items():
        if stack(c, int(a, 16)):
            continue
        got, typ = fin.get(a), types.get(a, "i32")
        if got is None and a not in wr:
            # replay never saw this address and the kernel did not write it: no entry value, cannot be judged
            continue
        if got is None:
            same = False
        elif typ == "f32":
            same = ulp32(as_f32(exp), as_f32(got)) <= ulp
        elif typ in ("u8", "i8"):
            same = (exp ^ got) & 0xFF == 0
        elif typ in ("u16", "i16"):
            same = (exp ^ got) & 0xFFFF == 0
        else:
            same = exp == got
        if not same:
            was = (c.get("mem_in") or {}).get(a)
            bad.append(("write" if a in wr else "missed_write", f"[{a}] game {was}->{exp} kernel {got}"))
    # rec v6: the kernel's writes at each call must match the game's memory just before that call
    ptyp = {a: t for d in c.get("callees") or [] for a, t in (d.get("pre_types") or {}).items()}
    cl = c.get("callees") or []
    for m in r.get("pre") or []:
        exp, got, typ = m["game"], m["kernel"], ptyp.get(m["a"], "i32")
        if stack(c, int(m["a"], 16)):
            # a frame slot matters to a callee only if the callee is handed a pointer to it
            d = cl[m["i"]] if m.get("i") is not None and m["i"] < len(cl) else {}
            ptrs = [v for v in (d.get("args") or []) + [d.get("ecx"), d.get("edx")] if v]
            if not any(0 <= int(m["a"], 16) - v < 8 for v in ptrs):
                continue
        if typ == "f32":
            same = ulp32(as_f32(exp), as_f32(got)) <= ulp
        else:
            same = (exp ^ got) & {"u8": 0xFF, "i8": 0xFF, "u16": 0xFFFF, "i16": 0xFFFF}.get(typ, 0xFFFFFFFF) == 0
        if not same:
            bad.append(("write_before_call", f"[{m['a']}] before {m['fn']}: game {exp} kernel {got}"))
    # The decompile lists a __thiscall callee's ECX (and a __fastcall one's ECX, EDX) before its stack args
    rec = [(d["fn"], d["args"], d.get("ecx"), d.get("edx")) for d in c.get("callees") or [] if not x.is_lib(d["fn"])]
    ker = [(str(d["fn"]).lower().lstrip("0"), [int(a) & 0xFFFFFFFF for a in d.get("args", [])])
           for d in r.get("calls") or []]
    ker = [k for k in ker if not x.is_lib(k[0])]

    def ok(k, g):
        sig = x.arity_of(k[0])

        def eq(v, full):
            # v = registers the kernel listed first (ECX, EDX); masks from the callee's signature after them. Args
            # past the six recorded stack dwords cannot be compared.
            ka = k[1]
            ms = [0xFFFFFFFF] * v + sig if sig is not None else []
            if sig is not None:
                ka = ka[:len(ms)]
            ms = ms + [0xFFFFFFFF] * (len(ka) - len(ms))
            return all((a ^ (b or 0)) & m == 0 for a, b, m in zip(ka, full, ms))
        return k[0] == g[0] and any(eq(v, full) for v, full in enumerate((g[1], [g[2]] + g[1], [g[2], g[3]] + g[1])))

    if not (len(ker) == len(rec) and all(ok(k, g) for k, g in zip(ker, rec))):
        n = next((i for i, (k, g) in enumerate(zip(ker, rec)) if not ok(k, g)), min(len(ker), len(rec)))
        bad.append(("calls", f"differ at call {n}: game {rec[n] if n < len(rec) else None} "
                             f"kernel {ker[n] if n < len(ker) else None}"))
    return bad


def unobserved(c, r):
    """Kernel writes outside the stack that the recording does not observe (spec gaps for O lines)."""
    seen = set(c.get("mem_out") or {})
    return [a for a in (r or {}).get("writes") or {} if a not in seen and not stack(c, int(a, 16))]


def _spec(d):
    return d / "spec.txt" if (d / "spec.txt").exists() else d.parent / "spec.txt"


def load_cases(addr, dirs):
    """Cases of addr from each recording folder (cases/<addr>.jsonl or <addr>.jsonl, plus <addr>.regions), with the
    old tool's filters applied (split not yet)."""
    cases = []
    for k_dir, d in enumerate(dirs):
        f = d / "cases" / f"{addr}.jsonl" if (d / "cases").exists() else d / f"{addr}.jsonl"
        if not f.exists():
            continue
        side = {}     # M ranges (<fn>.regions): entry memory and what each callee changed
        if f.with_suffix(".regions").exists():
            for l in open(f.with_suffix(".regions")):
                x = json.loads(l)
                side[x["id"]] = x
        snap = d / "ai_rec_data.bin" if (d / "ai_rec_data.bin").exists() else d.parent / "ai_rec_data.bin"
        for l in open(f):
            c = json.loads(l)
            x = side.get(c["id"])
            if x:          # recorded path values win over range bytes
                mi = c.setdefault("mem_in", {})
                for start, hx in x["mem"]:
                    raw, st = bytes.fromhex(hx), int(start, 16)
                    for k, v in enumerate(struct.unpack_from(f"<{len(raw) // 4}I", raw)):
                        mi.setdefault(f"{(st + 4 * k) & 0xFFFFFFFF:x}", v)
                for k, ch in x["post"].items():
                    if int(k) < len(c.get("callees", [])):
                        mp = c["callees"][int(k)].setdefault("mem_post", {})
                        for ad, v in ch.items():
                            mp.setdefault(ad, v)
            c["rid"], c["id"] = c["id"], k_dir << 32 | c["id"]   # ids restart in every recording
            if snap.exists():   # the exe's globals at battle start (the harness reads unrecorded globals from it)
                c["data_snap"] = str(snap.resolve())
            # a callee that is the function itself at its own entry esp is the recorder seeing this same call twice
            if any(str(e.get("fn", "")).lstrip("0") == addr and e.get("esp") == c.get("esp")
                   for e in c.get("callees") or []):
                c["callees"] = [e for e in c["callees"]
                                if not (str(e.get("fn", "")).lstrip("0") == addr and e.get("esp") == c.get("esp"))]
            cases.append(c)
    return cases


def drop_lost(cases, dirs):
    """Drop a case when another recorded path ran the same blocks and its callee list only adds trapped functions
    to this one's (the recorder sometimes loses a call into another trapped function: 4c39e0)."""
    trapped = set()
    for d in dirs:
        sp = _spec(d)
        if sp.exists():
            trapped |= {l.split()[1].lstrip("0") for l in open(sp) if l.startswith("F ")}
    paths = {(tuple(c.get("blocks") or ()), tuple(str(x.get("fn", "")).lstrip("0") for x in c.get("callees") or ()))
             for c in cases}

    def lost(c):
        bl, fs = tuple(c.get("blocks") or ()), [str(x.get("fn", "")).lstrip("0") for x in c.get("callees") or ()]
        for pb, pf in paths:
            if pb != bl or len(pf) <= len(fs):
                continue
            it, extra = iter(fs), []
            nxt = next(it, None)
            for f in pf:
                if f == nxt:
                    nxt = next(it, None)
                else:
                    extra.append(f)
            if nxt is None and extra and all(f in trapped for f in extra):
                return True
        return False
    return [c for c in cases if not lost(c)] or cases


def run_kernel(cmd, cwd, cases):
    """(stdout, stderr, returncode); a kernel that loops forever is killed with its process group."""
    proc = subprocess.Popen(cmd, shell=True, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = proc.communicate("".join(json.dumps(c) + "\n" for c in cases), timeout=30 + len(cases) / 100)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, 9)
        out, err = proc.communicate()
        out = "".join(json.dumps({"id": c["id"], "error": "timeout: kernel did not finish"}) + "\n" for c in cases)
    return out, err, proc.returncode


def replay(t, addr, case_dirs, split="all", show=5):
    """Replay addr's recorded cases from case_dirs (recording folders) through its registered kernel. Returns the
    old tool's --json dict; the case objects of failing cases (first `show`) are in out["fails"]. Raises SystemExit
    like the old tool when addr is not registered or there are no cases."""
    x = Ctx(t)
    addr = addr.lower().replace("0x", "").lstrip("0")
    reg = x.registry().get(addr)
    if not reg:
        raise SystemExit(f"{addr} not in {x.kdir / 'registry.tsv'}")
    cmd = reg["cmd"]
    if cmd == "rs":
        cmd = f"{os.environ.get('KBIN', str(x.kdir / 'rs/target/release/ntw_kernels'))} {addr}"
    ret = reg["ret"]
    ulp = reg["ulp"] if reg["ulp"] is not None else (4 if ret == "f32" else 64)
    dirs = [Path(d) for d in case_dirs]
    cases = load_cases(addr, dirs)
    cases = [c for c in cases if split == "all" or held(c) == (split == "held")]
    # a call that never returned has no result and a cut callee list: nothing to judge
    cases = [c for c in cases if c.get("complete")] or cases
    cases = drop_lost(cases, dirs)
    if not cases:
        raise SystemExit("no cases")
    stdout, stderr, rc = run_kernel(cmd, x.kdir.parent, cases)
    res = {}
    for l in stdout.splitlines():
        try:
            r = json.loads(l)
            res[r["id"]] = r
        except (ValueError, KeyError):
            pass
    kinds, fails = collections.Counter(), []
    for c in cases:
        b = judge(x, c, res.get(c["id"]), ret, ulp, addr)
        if b:
            kinds[b[0][0]] += 1
            fails.append((c, b))
    allblk = []
    for d in dirs:
        sp = d / "spec.txt"
        if sp.exists():
            cur = None
            for l in open(sp):
                q = l.split()
                if q and q[0] == "F":
                    cur = q[1].lower().lstrip("0")
                elif q and q[0] == "B" and cur == addr and q[1].lower().lstrip("0") not in allblk:
                    allblk.append(q[1].lower().lstrip("0"))
    # blocks the lead proved unreachable (kernels/unreachable.tsv) do not count against coverage
    un = x.kdir / "unreachable.tsv"
    dead = {q[1] for q in (l.split("\t") for l in open(un) if not l.startswith("#"))
            if len(q) > 1 and q[0] == addr} if un.exists() else set()
    allblk = [b for b in allblk if b not in dead]
    ran = collections.Counter(b for c in cases for b in c.get("blocks") or [])
    failed_in = collections.Counter(b for c, _ in fails for b in c.get("blocks") or [])
    out = {"fn": addr, "split": split, "blocks": len(allblk), "blocks_run": sum(1 for b in allblk if ran[b]),
           "blocks_never_run": [b for b in allblk if not ran[b]],
           "blocks_only_in_fails": [b for b in allblk if ran[b] and failed_in[b] == ran[b]], "cases": len(cases),
           "pass": len(cases) - len(fails), "fail_kinds": dict(kinds), "stderr": stderr[-500:] if rc else ""}
    out["fails"] = [{"case": c, "problems": b} for c, b in fails[:show]]
    out["missing_paths"] = dict(collections.Counter(
        suggest(c, m) for c in cases for m in (res.get(c["id"]) or {}).get("missing") or []).most_common(40))
    out["unobserved_writes"] = dict(collections.Counter(
        suggest(c, a) for c in cases for a in unobserved(c, res.get(c["id"]))).most_common(40))
    # JSON round trip so problems are lists, as in the old tool's printed JSON
    return json.loads(json.dumps(out))


def verdict(out):
    """T10a verdict for a replay dict: PASS, missing_input (only missing inputs failed) or FAIL."""
    miss = out["fail_kinds"].get("missing_input", 0)
    return finish({"n": out["cases"], "pass": out["pass"], "missing": miss, "used": []})["verdict"]


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from .. import target as T

    def do_replay(a):
        import resource
        if a.split != "dev" and os.environ.get("REPLAY_LEAD") != "1":
            sys.exit("held-out cases are for the lead's acceptance run only (REPLAY_LEAD=1)")
        t = T.load(a.target)
        recs = t.data_path("recordings")
        dirs = [d for x in a.dirs for d in x.split(",") if d]     # kloop passes several recordings as a comma list
        dirs = [d if Path(d).exists() or not recs else str(recs / Path(d).name) for d in dirs]
        # one function's cases can be huge (6f6620: 155 MB of cases took a replay to 15.8 GB): cap the address space
        resource.setrlimit(resource.RLIMIT_AS, (REPLAY_MEM, REPLAY_MEM))
        try:
            out = replay(t, a.addr, dirs, split=a.split, show=a.show)
        except MemoryError:
            print(json.dumps({"fn": a.addr, "cases": 0, "pass": 0, "fail_kinds": {"too_big": 1}}))
            print(f"replay: over the {REPLAY_MEM >> 30} GB memory cap; this function's cases are too big to replay",
                  file=sys.stderr)
            sys.exit(1)
        if a.json:
            print(json.dumps(out))
        else:
            fk = out["fail_kinds"]
            print(f"{out['fn']} {a.split}: {out['pass']}/{out['cases']} pass {verdict(out)}"
                  + (f"; fails {fk}" if fk else "")
                  + (f"; blocks run {out['blocks_run']}/{out['blocks']}" if out["blocks"] else ""))
            if out["blocks_never_run"]:
                print("  blocks never run (untested branches):", " ".join(out["blocks_never_run"][:12]))
            if out["blocks_only_in_fails"]:
                print("  blocks run only by failing cases:", " ".join(out["blocks_only_in_fails"][:12]))
            if out["stderr"]:
                print("kernel stderr:", out["stderr"])
            for f in out["fails"]:
                print(f"  case {f['case']['id']}: " + "; ".join(f"{k} {d}" for k, d in f["problems"][:3]))
        sys.exit(0 if out["pass"] == out["cases"] else 1)

    c = sub.add_parser("replay", help="replay recorded NTW calls through a translated kernel and judge it")
    c.add_argument("addr")
    c.add_argument("dirs", nargs="+", help="recording folders (a name alone is looked up in [data] recordings)")
    c.add_argument("--split", default="dev", choices=["dev", "held", "all"])
    c.add_argument("--show", type=int, default=5)
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=do_replay)
