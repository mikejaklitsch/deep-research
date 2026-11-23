"""T7b: rekit.nav tree, callers, refs against goldens from the old ntw_nav, which ran on the frozen T7a fixtures
(tests/golden/t7b/README.md). The NTW target is the real one with every data path pointed at the fixtures."""
import dataclasses
from pathlib import Path

from rekit import nav, target as T

G = Path(__file__).parent / "golden/t7b"
FX = Path(__file__).parent / "golden/fixtures/t7a"
ADDRS = ["7ee750", "64f790", "6e8720"]


def _ntw():
    t = T.load("ntw-1.3.0")
    r = FX / "root"
    data = dict(t.data, functions=str(r / "re/coverage/functions.txt"), labels=str(r / "re/labels.tsv"),
                kernels_status=str(r / "kernels/status.tsv"), notes=[str(FX / "notes")], root=str(r),
                mention_files=[], coverage_runs=str(r / "runs/cov*_cov.txt"), cards=str(r / "fastsim/cards/*.md"),
                labs=str(FX / "labs"), kernels_src=str(r / "kernels/rs/src/k"))
    data.pop("symbols", None)
    return dataclasses.replace(t, data=data, ghidra=dict(t.ghidra, out=str(FX / "out"), typed_out=str(FX / "out_typed")))


def _gold(name):
    # the old tool printed with a trailing newline and named itself ntw-nav
    return (G / f"{name}.txt").read_text().removesuffix("\n").replace("ntw-nav ", "rk nav ")


def _check(cases):
    t = _ntw()
    bad = [name for name, argv in cases if nav.run(t, argv)[0] != _gold(name)]
    assert not bad, bad


def test_tree():
    _check([(f"tree_{a}", ["tree", a]) for a in ADDRS] + [(f"tree_{a}_depth2", ["tree", a, "--depth", "2"])
                                                          for a in ADDRS])


def test_callers():
    _check([(f"callers_{a}", ["callers", a]) for a in ADDRS])


def test_refs():
    _check([(f"refs_{a}", ["refs", a]) for a in ADDRS])


# ---- N4: x64 callers from one E8/E9 sweep (cached in work/eu5-1.4.9/calls_e8_<md5>.npz) ----------------------------
def test_eu5_callers_from_e8_sweep():
    t = T.load("eu5-1.4.9")
    ix = nav.Index(t)
    want = {0x147eb4590, 0x1481ef640, 0x1495c7650}
    assert want <= set(ix.callers[0x147edc0b0]), ix.callers[0x147edc0b0]
    out = nav.callers(ix, 0x147edc0b0)
    assert all(f"{a:08x}" in out for a in want), out
    line = next(l for l in nav.card(ix, 0x147edc0b0).splitlines() if l.startswith("callers: "))
    assert "147eb4590" in line, line
    assert 0x147edc0b0 in ix.calls[0x147eb4590]


def test_eu5_graph_agrees_with_scan_callers():
    """The cached graph names the same callers as rekit.scan.callers on 20 sampled callees."""
    import numpy as np
    from rekit import scan as SC
    from rekit.pe import for_target
    t = T.load("eu5-1.4.9")
    src, dst = nav.call_graph_cache(t)
    u = np.unique(dst)
    sample = [0x147edc0b0, 0x147ec6750] + [int(x) for x in u[np.linspace(0, len(u) - 1, 18).astype(int)]]
    got = {f: set(src[dst == f].tolist()) for f in sample}
    want = {f: set() for f in sample}
    for r in SC.callers(for_target(t), sample):
        if r.func is not None and r.func != r.target:
            want[r.target].add(r.func)
    bad = {f"{f:x}": (len(got[f]), len(want[f])) for f in sample if got[f] != want[f]}
    assert not bad, bad
