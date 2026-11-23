"""Perturbed cases for the replay judge: vary the inputs of each saved case so a WEAK verdict can move.

    rk judge run --all --perturb 20 [--seed S]

A WEAK verdict means some CURVE slot was the same in every saved case, so a kernel that hard-codes it passes.
For each saved case the real function runs once on its frozen pages with a read hook. Its "read" targets are the
scalar values it read: reads on saved pages that are not code or constants (game heap and stack, or a writable image
section such as the defines) whose value is not a pointer (it points into the saved pages or the image, or the run
reads within DEREF above it). Its "page" targets are the other nonzero, non-pointer qwords on the pages it read.
N perturbed cases rewrite one to three read targets with rekit.judge.fn.vary (the routine judge fn uses for edges);
N more rewrite one to three page targets in the NEAR band (vary_near): the real output cannot change, so these
catch a kernel that reads a field the code does not. The real code and the kernel run on the varied memory (rows
with "writes", applied by core.emulator). A varied case whose real
run cannot finish is dropped by the judge fn rule (invalid_reason: no_return, bad_pointer, ran_data), or no_curve
(a lambda that returned without building a curve) or cpu_fault (a fault in exe code, e.g. a division by zero);
the rest are judged with the saved cases by core.judge, so the verdict format is the same.

Bands: a varied case is NEAR when every varied value stays in its saved value's range (see band()), else EXTREME.
Verdict with perturbation: FAIL when a NEAR case fails (a wrong formula), FAIL_RANGE when only EXTREME cases fail
(a missing saturation or overflow branch: game values in 1e5 fixed point rarely get there), else PASS or WEAK; a
PASS on thin varied evidence (rekit.judge.fn.thin, over the kept read cases) is WEAK. CONST: a WEAK whose real
output was the same on every saved and varied case, on enough read cases (not thin), with the kernel matching it:
the function ignores every scalar the perturbation reaches. It does not prove the function constant (values behind
pointers, callee results and untaken branches stay untested); check the kernel's literals against the code.
Report per kernel: verdict and distinct outputs before and with perturbation, varied cases kept per band, dropped
by reason, and the first failing varied case with a guess at the missing operation.
"""
import bisect
import random

from unicorn import UC_HOOK_MEM_READ

from .core import emulator, judge
from .eu5 import site
from .fn import MIN_SHARE, MIN_VALID, invalid_reason, thin, vary

PAGE = 0x1000
WRITABLE = 0x80000000


def targets(pe, r):
    """[(addr, size, value, how)] the values a perturbed case may vary for row r (see the module doc): how "read"
    for the scalar reads of the real run, "page" for the other nonzero qwords on the pages it read (varied in the
    NEAR band only). A value the run dereferences (a later read within DEREF above it) is a pointer and is left,
    as is a qword that points into the saved pages or the image."""
    x = emulator(pe, r)
    saved = {int(a, 16) for a in r["pages"]}
    seen = {}

    def hook(uc, access, addr, size, value, _):
        if addr not in seen and size in (1, 2, 4, 8):
            seen[addr] = size
    h = x.u.hook_add(UC_HOOK_MEM_READ, hook)
    try:
        site(r).truth(x, r)
    except Exception:
        return []
    finally:
        x.u.hook_del(h)
    writable = [(x.backend.base + s.rva, x.backend.base + s.rva + max(s.vsize, s.raw_size))
                for s in pe.sections if s.flags & WRITABLE]
    rsp = int(r["rsp"], 0)
    reads = sorted(seen)

    def pointer(v):
        if (v & ~(PAGE - 1)) in saved or x.in_image(v):
            return True
        i = bisect.bisect_left(reads, v)
        return i < len(reads) and reads[i] < v + DEREF       # dereferenced by the run

    def data(a, n):
        if (a & ~(PAGE - 1)) not in saved or (a + n - 1) & ~(PAGE - 1) not in saved:
            return False
        if x.in_image(a) and not any(lo <= a < hi for lo, hi in writable):
            return False                                  # code and constants
        return not rsp - 8 <= a < rsp + 0x40              # return address and the shadow space
    out, covered = [], set()
    for a, n in sorted(seen.items()):
        covered.update(range(a & ~7, a + n, 8))
        if not data(a, n):
            continue
        v = int.from_bytes(x.read(a, n), "little", signed=True)
        if n == 8 and pointer(v & (1 << 64) - 1):
            continue
        out.append((a, n, v, "read"))
    for pg in sorted({a & ~(PAGE - 1) for a in seen}):
        for a in range(pg, pg + PAGE, 8):
            if a in covered or not data(a, 8):
                continue
            v = int.from_bytes(x.read(a, 8), "little", signed=True)
            if v and not pointer(v & (1 << 64) - 1):
                out.append((a, 8, v, "page"))
    return out


DEREF = 0x100000         # a read this far above a value marks the value as a pointer (struct and array offsets)
NEAR_FACTOR = 4          # NEAR: within this factor of the saved value (or of 1.0 = 1e5 when it is small)


def band(v, w, size):
    """"near" when the varied value w stays in the saved value v's range: 0, the same sign as v with
    |w| <= NEAR_FACTOR x max(|v|, 1e5), or (v == 0) |w| <= NEAR_FACTOR x 1e5; bytes are always near.
    Else "extreme" (huge magnitudes, I64 limits, random 64-bit values)."""
    if size == 1 or w == 0:
        return "near"
    lim = NEAR_FACTOR * max(abs(v), 100000)
    if abs(w) > lim:
        return "extreme"
    return "near" if v == 0 or (w > 0) == (v > 0) else "extreme"


def vary_near(rnd, v):
    """A NEAR-band variant of the qword v (see band()), for the "page" targets."""
    m = NEAR_FACTOR * max(abs(v), 100000)
    w = rnd.choice((v + 1, v - 1, v * 2, v // 2, v * 3 // 2, (1 if v > 0 else -1) * rnd.randint(1, m), 0))
    return w if w != v and band(v, w, 8) == "near" else v // 2


def variants(pe, r, n, seed, i=0):
    """Up to 2n varied copies of row r ({..., "writes": [[addr, hex], ...], "band": near|extreme}) whose real run
    finishes, and {reason: count} for the dropped ones: n that vary one to three "read" targets with fn.vary, and
    n that vary one to three "page" targets in the NEAR band. A case is near when every write in it is near."""
    tg = targets(pe, r)
    pools = [[t for t in tg if t[3] == "read"], [t for t in tg if t[3] == "page"]]
    out, dropped = [], {}
    for pool, how in zip(pools, ("read", "page")):
        if not pool:
            dropped["no_targets"] = dropped.get("no_targets", 0) + n
            continue
        for j in range(n):
            rnd = random.Random(f"{seed}:{i}:{j}" if how == "read" else f"{seed}:{i}:page:{j}")
            pick = rnd.sample(pool, min(len(pool), rnd.choice((1, 1, 2, 3))))
            writes, bands = [], set()
            for a, sz, v, _ in pick:
                w = vary(rnd, v, sz) if how == "read" else vary_near(rnd, v)
                bands.add(band(v, w, sz))
                writes.append([a, (w & (1 << 8 * sz) - 1).to_bytes(sz, "little").hex()])
            rv = dict(r, writes=writes, band="extreme" if "extreme" in bands else "near", how=how)
            x = emulator(pe, rv)
            try:
                site(rv).truth(x, rv)
            except Exception as ex:
                why = invalid_reason(x, ex)
                if why:
                    k = why[0]
                elif "without calling the converter builder" in str(ex):
                    k = "no_curve"
                else:
                    k = "cpu_fault"
                dropped[k] = dropped.get(k, 0) + 1
                continue
            out.append(rv)
    return out, dropped


I64_MAX, I64_MIN = (1 << 63) - 1, -(1 << 63)


def op_guess(want, got):
    """A cheap guess at the missing operation from the first differing slot (want: exe, got: kernel)."""
    for w, g in zip(want, got):
        if w == g:
            continue
        if w in (I64_MAX, I64_MIN):
            return "saturation to the I64 limit missing (1e5 -> 2^30 conversion or multiply overflow)"
        if g in (I64_MAX, I64_MIN):
            return "kernel saturates where the exe does not (wrong guard or limit)"
        if g == 0:
            return "kernel takes a zero path the exe does not (guard on a huge value)"
        if (w - g) % (1 << 64) == 0 or abs(w) > (1 << 62) or abs(g) > (1 << 62):
            return "64-bit wrap: multiply or add overflows differently"
        return "different value: formula or rounding"
    return ""


def _first_fail(rows, kernel, addr, pe):
    for rv in rows:
        e = judge([rv], {addr: kernel}, pe)[addr]
        if e["verdict"] == "FAIL":
            f = e["fails"][0] if e["fails"] else {"want": None, "got": None}
            return {"seq": rv.get("seq"), "band": rv["band"], "how": rv.get("how"), "writes": [[hex(a), b] for a, b in rv["writes"]],
                    "want": f["want"], "got": f["got"],
                    "op": op_guess(f["want"], f["got"]) if f["want"] is not None else e["errors"][:1]}
    return None


def run(rows_by_addr, kernels, pe, n, seed=0):
    """{addr: report} for each function with saved rows and a kernel. report: before (saved cases), near (saved +
    near cases), after (saved + all varied), verdict, varied {near, extreme}, requested, dropped {reason: count},
    first_fail (the first failing varied case: band, writes, want, got, op guess).
    verdict: FAIL when a near case fails (a wrong formula); FAIL_RANGE when only extreme cases fail (a missing
    saturation branch); else after's verdict, with PASS made WEAK when the kept varied cases are thin
    (rekit.judge.fn.thin: under MIN_VALID or under MIN_SHARE of the requested ones)."""
    res = {}
    for addr, rows in sorted(rows_by_addr.items()):
        if addr not in kernels:
            continue
        k = kernels[addr]
        before = judge(rows, {addr: k}, pe)[addr]
        varied, dropped = [], {}
        for i, r in enumerate(rows):
            v, d = variants(pe, r, n, seed, i)
            varied += v
            for kk, c in d.items():
                dropped[kk] = dropped.get(kk, 0) + c
        near = [v for v in varied if v["band"] == "near"]
        ext = [v for v in varied if v["band"] == "extreme"]
        en = judge(rows + near, {addr: k}, pe)[addr]
        after = judge(rows + varied, {addr: k}, pe)[addr]
        nread = sum(v["how"] == "read" for v in varied)
        e = {"before": before, "near": en, "after": after,
             "varied": {"near": len(near), "extreme": len(ext), "read": nread, "page": len(varied) - nread},
             "requested": n * len(rows), "dropped": dropped}
        if en["verdict"] == "FAIL":
            e["verdict"] = "FAIL"
            e["first_fail"] = _first_fail(near, k, addr, pe)
        elif after["verdict"] == "FAIL":
            e["verdict"] = "FAIL_RANGE"
            e["first_fail"] = _first_fail(ext, k, addr, pe)
        else:
            e["verdict"] = after["verdict"]
            if e["verdict"] == "PASS" and thin(nread, e["requested"]):
                e["verdict"], e["thin"] = "WEAK", True
            elif (e["verdict"] == "WEAK" and after["distinct"] == 1 and after["pass"] == after["n"]
                  and not thin(nread, e["requested"])):
                e["verdict"] = "CONST"
        res[addr] = e
    return res


def line(addr, e):
    b, a, nr = e["before"], e["after"], e["near"]
    s = (f"{addr} {b['verdict']} -> {e['verdict']} near {nr['pass']}/{nr['n']} all {a['pass']}/{a['n']} "
         f"distinct {b.get('distinct')} -> {a.get('distinct')} varied near {e['varied']['near']} extreme "
         f"{e['varied']['extreme']} (read {e['varied'].get('read')} of {e['requested']}, page {e['varied'].get('page')})")
    if e.get("thin"):
        s += f" (thin: floor {MIN_VALID}, {MIN_SHARE:.0%})"
    if e["dropped"]:
        s += " dropped " + " ".join(f"{k} {v}" for k, v in sorted(e["dropped"].items()))
    if e["verdict"] == "WEAK" and a.get("constant_p"):
        s += f" constant p{a['constant_p']}"
    f = e.get("first_fail")
    if f:
        s += f" first fail ({f['band']}, {f.get('how')}) want {f['want']} got {f['got']} seq {f['seq']} writes {f['writes']}"
    elif a["errors"]:
        s += f" err {a['errors'][0][:120]}"
    return s


def movement(res):
    """{"WEAK -> PASS": n, ...} over the report."""
    m = {}
    for e in res.values():
        k = f"{e['before']['verdict']} -> {e['verdict']}"
        m[k] = m.get(k, 0) + 1
    return dict(sorted(m.items()))
