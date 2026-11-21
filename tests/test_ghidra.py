"""T4: rekit.ghidra against goldens from the old wrappers (tests/golden/t4, see its README).
Decompiled C must be byte-identical; xrefs compare as sets. Tests that start Ghidra are skipped with RK_SKIP_GHIDRA=1.
Every Ghidra session here runs with an 8G heap (RK_GHIDRA_MAXMEM) so a running game keeps its memory."""
import os
import re
import shutil
import tempfile
from pathlib import Path

from rekit import ghidra as G
from rekit import target as T

os.environ.setdefault("RK_GHIDRA_MAXMEM", "8G")
GOLD = Path(__file__).parent / "golden/t4"
SKIP = os.environ.get("RK_SKIP_GHIDRA") == "1"
NTW_FUNCS = [0x401710, 0x6d5c70, 0x7ee750, 0x7ee760, 0x64f790]
EU5_ROOTS = [0x147ec6750, 0x141b82b60, 0x14819b1a0, 0x1482534d0, 0x148236e40]


def _tmp(tag):
    """A fresh dir under /tmp (left in place, never deleted by the tests)."""
    return Path(tempfile.mkdtemp(prefix=f"rk_t4_{tag}_"))


def _same(a, b):
    assert Path(a).read_bytes() == Path(b).read_bytes(), f"{a} differs from golden {b}"


def test_headless_cmd_ntw():
    t = T.load("ntw-1.3.0")
    c = G.headless_cmd(t, "DecompileAt.java", ["/x", "0x401710"])
    assert c[:2] == ["flock", str(Path.home() / "ghidra_ntw/.ndec.lock")], c[:2]
    assert c[c.index("-process") + 1] == "Napoleon.exe"
    assert "-readOnly" in c and "-noanalysis" in c
    assert c[c.index("-scriptPath") + 1] == str(G.ROOT / "ghidra_scripts")
    assert c[-4:] == ["-postScript", "DecompileAt.java", "/x", "0x401710"]
    assert "GHIDRA_HEADLESS_MAXMEM=8G" in c and c[c.index("-process") - 3].endswith("support/analyzeHeadless")
    w = G.headless_cmd(t, "DecompileAt.java", ["/x"], write=True)
    assert "-readOnly" not in w and w[0] == "flock"


def test_headless_cmd_eu5():
    t = T.load("eu5-1.4.9")
    c = G.headless_cmd(t, "DecompileTree.java", ["/x", 0, 5, "0x147ec6750"])
    assert "flock" not in c                      # no lock in the eu5 target file
    assert c[c.index("-process") + 1] == "eu5_1119.exe"
    assert c[c.index("-process") - 2:c.index("-process")] == [str(Path.home() / "ghidra_proj149"), "eu5"]
    assert "-readOnly" in c and c[-3:] == ["0", "5", "0x147ec6750"]
    old = os.environ.pop("RK_GHIDRA_MAXMEM", None)
    try:
        assert "GHIDRA_HEADLESS_MAXMEM=12G" in G.headless_cmd(t, "X.java", [])
    finally:
        if old:
            os.environ["RK_GHIDRA_MAXMEM"] = old


def test_ntw_decompile():
    if SKIP:
        return
    t = T.load("ntw-1.3.0")
    out = _tmp("ntw")
    r = G.decompile(t, NTW_FUNCS, out=out)
    assert r[0x6d5c70] is None, r              # golden: "no function at 006d5c70"
    gold = sorted(p.name for p in (GOLD / "ntw").glob("f_*.c"))
    assert sorted(p.name for p in out.glob("f_*.c")) == gold
    for va in NTW_FUNCS:
        if r[va]:
            _same(r[va], GOLD / "ntw" / f"f_{va:x}.c")
    assert G.decompile(t, [0x401710], out=out)[0x401710] == out / "f_401710.c"   # skip_existing: no session
    c = G.decompile(t, [0x7ee780], containing=True, out=_tmp("ntwc"), skip_existing=False)
    assert c[0x7ee780].name == "f_7ee760.c"
    _same(c[0x7ee780], GOLD / "ntw/containing/f_7ee760.c")


def test_ntw_xrefs_blocks():
    if SKIP:
        return
    t = T.load("ntw-1.3.0")
    want = set()
    for l in open(GOLD / "ntw/xrefs_0x7ee750.log"):
        m = G.XREF.search(l)
        want.add((int(m.group(1), 16), int(m.group(2), 16), m.group(3), int(m.group(4), 16) if m.group(4) else None))
    got = G.xrefs(t, [0x7ee750])
    assert len(want) == 10 and set(got) == want, set(got) ^ want
    f = G.blocks(t, [0x7ee750], _tmp("blk") / "blocks.tsv")
    _same(f, GOLD / "ntw/blocks_0x7ee750.tsv")


def test_eu5_tree():
    if SKIP:
        return
    t = T.load("eu5-1.4.9")
    out = _tmp("eu5")
    got = G.decompile_tree(t, EU5_ROOTS, depth=0, max_funcs=5, out=out)
    assert [p.name for p in got] == sorted(f"f_{a:x}.c" for a in EU5_ROOTS)
    for p in got:
        _same(p, GOLD / "eu5" / p.name)
    _same(out / "calls.tsv", GOLD / "eu5/calls.tsv")


def test_target_add():
    """import_exe end to end on notepad.exe (x64, small: full analysis), into temp dirs only."""
    if SKIP:
        return
    tmp = _tmp("add")
    exe = tmp / "src" / "notepad.exe"
    exe.parent.mkdir()
    shutil.copy2("/mnt/c/Windows/System32/notepad.exe", exe)
    saved = {k: os.environ.get(k) for k in ("RK_TARGETS_DIR", "RK_GHIDRA_PROJECTS")}
    os.environ["RK_TARGETS_DIR"], os.environ["RK_GHIDRA_PROJECTS"] = str(tmp / "targets"), str(tmp)
    try:
        t = G.import_exe(exe, "rktest-notepad", plugin="")
        assert t.file == tmp / "targets/rktest-notepad.toml" and t.exe == tmp / "ghidra_rktest-notepad/notepad.exe"
        from rekit.pe import PE
        pe = PE(exe)
        assert t.md5 == pe.md5 and t.module_size == pe.size_of_image and t.process == "notepad.exe"
        assert t.ghidra["program"] == "notepad.exe" and t.ghidra["analyzed"] is True
        assert (tmp / "ghidra_rktest-notepad/rktest-notepad.gpr").exists()
        r = G.decompile(t, [pe.base + int(pe.pdata[0, 0])])    # first .pdata function, in the new project
        f = next(iter(r.values()))
        assert f and f.parent == tmp / "ghidra_rktest-notepad/out" and re.search(r"\w+\s*\(", f.read_text())
        assert not (T.ROOT / "targets/rktest-notepad.toml").exists()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
