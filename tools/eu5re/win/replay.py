"""Judge Python translations of eu5.exe converter lambdas against the real code.

    C:\\Python312\\python.exe replay.py CASES.jsonl KERNEL_DIR OUT.json [--only 14821ce40,...] [--truth-only]

Snapshot cases (probe p_lsnap.js + snap_handler.py; rows carry "pages"): the probe froze the worker thread, the
runner ran the real lambda in unicorn on that state and saved every page it read. Replay serves only those pages,
so it needs no game and has no drift. A kernel read outside them is reported as missing_input.
Live cases (p_lcase.js; rows carry "stk" only): memory comes from the running game, which must stay paused.

Truth = the CURVE (kind, p0..p4) the lambda passes to the converter builder FUN_141b82b60.
KERNEL_DIR/k_<addr>.py run(x, a) must return the same values for the p the kind uses.
"""
import base64
import importlib.util
import json
import os
import sys
import traceback
import zlib

sys.path.insert(0, os.path.dirname(__file__))
from live_emu import Live  # noqa: E402
from unicorn.x86_const import UC_X86_REG_R8  # noqa: E402

BUILDER = 0x141b82b60
USED = {0: [0], 1: [0], 2: [0, 1, 2, 3], 3: [0, 1, 2], 4: [0, 1, 2, 3], 5: [0, 1, 2, 3, 4], "v": [0]}


class Args:
    """The call at 0x147f9c801: rcx lambda object, rdx rbp+0x100, r8 rbp+0x2c0 (holds s), r9 rbp, then r14, r12."""
    def __init__(self, x, r):
        self.obj = int(r["obj"], 0)
        self.rbp = int(r["rbp"], 0)
        self.out = self.rbp + 0x100
        self.param3 = self.rbp + 0x2c0
        self.s = x.q(self.param3)
        self.param4 = self.rbp
        self.stack = [int(r["r14"], 0), int(r["r12"], 0)]


def overlays(r):
    return {int(r["rsp"], 0): bytes.fromhex(r["stk"])}


def pack_pages(pages):
    return {f"{a:x}": base64.b64encode(zlib.compress(d, 6)).decode() for a, d in pages.items()}


def unpack_pages(pp):
    return {int(a, 16): zlib.decompress(base64.b64decode(d)) for a, d in pp.items()}


class VArgs:
    """A virtual call snapshot (mode "vcall"): fn(rcx, rdx, r8, r9); the result is the qword at rdx."""
    def __init__(self, x, r):
        self.obj, self.out, self.r8, self.r9 = (int(r[k], 0) for k in ("rcx", "rdx", "r8", "r9"))


def run_truth(x, r):
    if r.get("mode") == "vcall":
        a = VArgs(x, r)
        x.call(int(r["fn"], 0), a.obj, a.out, a.r8, a.r9)
        return "v", [x.q(a.out), 0, 0, 0, 0], [x.q(a.out), 0, 0, 0, 0]
    a = Args(x, r)

    def at_builder(c):
        cv = c.reg(UC_X86_REG_R8)
        return c.b(cv + 0x80), [c.q(cv + 8 * i) for i in range(5)]
    x.call(0x140000000 + int(r["fn"], 16), a.obj, a.out, a.param3, a.param4, stack=a.stack,
           stop={BUILDER: at_builder}, peek=True)
    if not x.stopped:
        raise RuntimeError("returned without calling the converter builder")
    kind, p = x.stopped[1]
    return kind, p, [x.q(a.out + 8 + 8 * i) for i in range(5)]


def source(lv, r):
    if "pages" in r:
        return lv.frozen(unpack_pages(r["pages"]), int(r["base"], 0), int(r["teb"], 0))
    return lv


def truth(lv, r):
    return run_truth(source(lv, r).ctx(overlays(r), r.get("tid")), r)


def rva_fn(r):
    return r["fn"]


def load_kernel(kdir, fn):
    p = os.path.join(kdir, f"k_14{fn}.py")
    if not os.path.exists(p):
        return None
    spec = importlib.util.spec_from_file_location(f"k_{fn}", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    cases, kdir, out = sys.argv[1:4]
    only = None
    if "--only" in sys.argv:
        only = set(sys.argv[sys.argv.index("--only") + 1].split(","))
    truth_only = "--truth-only" in sys.argv
    sys.path.insert(0, kdir)
    lv = Live(require=False)
    res = {}
    for line in open(cases, encoding="utf-8"):
        for r in json.loads(line)["rows"]:
            fn = r["fn"] if r.get("mode") != "vcall" else r["fn"].removeprefix("0x").removeprefix("14")
            if only and fn not in only and "14" + fn not in only:
                continue
            e = res.setdefault(fn, {"n": 0, "pass": 0, "capture_match": 0, "errors": [], "fails": [], "vals": []})
            e["n"] += 1
            try:
                kind, p, built = truth(lv, r)
            except Exception as ex:
                e["errors"].append("truth: " + str(ex)[:200])
                continue
            e["kind"] = kind
            used = USED.get(kind, [])
            e["capture_match"] += all(built[i] == int(r["p"][i], 0) for i in used)
            e["vals"].append([p[i] for i in used])
            if truth_only:
                continue
            k = load_kernel(kdir, fn)
            if not k:
                e["errors"].append("no kernel")
                continue
            if hasattr(k, "USED"):   # callback curves (kind 6/7): the kernel names the CURVE slots it builds
                used = e["used"] = k.USED
                e["vals"][-1] = [p[i] for i in used]
            x = source(lv, r).ctx(overlays(r), r.get("tid"))
            a = VArgs(x, r) if r.get("mode") == "vcall" else Args(x, r)
            try:
                got = list(k.run(x, a))
            except Exception:
                e["errors"].append("kernel: " + traceback.format_exc(limit=2)[-300:])
                continue
            if x.missing:
                e["errors"].append("missing_input " + ",".join(hex(m) for m in x.missing[:4]) +
                                   " (the real code never read these pages: check the offset)")
                continue
            if all(i < len(got) and got[i] == p[i] for i in used):
                e["pass"] += 1
            elif len(e["fails"]) < 3:
                e["fails"].append({"s": hex(getattr(a, "s", a.obj)), "want": [p[i] for i in used], "got": got[:len(used)]})
    for e in res.values():
        # WEAK: a p value is the same in every case, so the cases cannot tell a constant from a computed value
        cols = list(zip(*e.pop("vals"))) if e.get("vals") else []
        e["constant_p"] = [e.get("used", USED.get(e.get("kind"), []))[i] for i, c in enumerate(cols) if len(set(c)) == 1]
    json.dump(res, open(out, "w"), indent=1)
    for fn, e in sorted(res.items()):
        tag = "PASS" if e["n"] and e["pass"] == e["n"] else ("TRUTH" if truth_only else "FAIL")
        weak = f" WEAK constant p{e['constant_p']}" if tag == "PASS" and e["constant_p"] and e["n"] > 1 else ""
        print(f"14{fn} {tag} {e['pass']}/{e['n']} kind {e.get('kind')} capture_match {e['capture_match']}/{e['n']}"
              + weak + (f" err {e['errors'][0][:160]}" if e["errors"] else ""))


if __name__ == "__main__":
    main()
