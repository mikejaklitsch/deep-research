"""T7a: rekit.nav against goldens from the old ntw_nav, which ran on the frozen copies in tests/golden/fixtures/t7a/
(tests/golden/t7a/README.md). The NTW target is the real one with every data path pointed at the fixtures."""
import dataclasses
import hashlib
import os
import re
import shutil
import tempfile
from pathlib import Path

from rekit import nav, target as T

G = Path(__file__).parent / "golden/t7a"
FX = Path(__file__).parent / "golden/fixtures/t7a"
ADDRS = ["401710", "7ee750", "7ee760", "64f790", "6e8720"]
TERMS = ["morale", r"0x1c\)"]


def _ntw(labels=None):
    t = T.load("ntw-1.3.0")
    r = FX / "root"
    data = dict(t.data, functions=str(r / "re/coverage/functions.txt"), labels=str(labels or r / "re/labels.tsv"),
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


def test_fixture_hashes():
    bad = []
    for line in (FX / "MD5SUMS").read_text().splitlines():
        h, p = line.split("  ", 1)
        if hashlib.md5((FX / p).read_bytes()).hexdigest() != h:
            bad.append(p)
    assert not bad, bad


def test_card():
    _check([(f"card_{a}", ["card", a]) for a in ADDRS])


def test_show_parts():
    _check([(f"show_{a}{s}", ["show", a] + x) for a in ADDRS
            for s, x in (("", []), ("_part0", ["--part", "0"]), ("_part1", ["--part", "1"]))])


def test_known():
    _check([(f"known_{a}", ["known", a]) for a in ADDRS] + [("known_words", ["known", "volley", "fire"])])


def test_search():
    _check([(f"search_{i}", ["search", t]) for i, t in enumerate(TERMS)])


def test_unread():
    _check([(f"unread_{a}", ["unread", a]) for a in ADDRS])


def test_label_and_wave_known():
    d = tempfile.mkdtemp(prefix="rk-t7a.")
    lab = os.path.join(d, "labels.tsv")
    shutil.copyfile(FX / "root/re/labels.tsv", lab)
    t = _ntw(labels=lab)
    assert nav.run(t, ["label", "0x401715", "test label"])[0] == "00401710\ttest label"
    assert "00401710\ttest label\n" in open(lab).read()
    tasks, out = os.path.join(d, "tasks.txt"), os.path.join(d, "out.txt")
    open(tasks, "w").write("read FUN_0064f790 and 6e8720\nnothing here\n")
    text, code = nav.run(_ntw(), ["wave-known", tasks, out])
    assert code == 3 and text.startswith("== KNOWN 64f790") and "== KNOWN 6e8720" in text
    assert "ALREADY WRITTEN about 64f790" in open(out).read().splitlines()[0]


def test_label_same_address_replaces():
    """Q2: a second label for an address that already has one replaces it (newest text wins); no second line."""
    d = tempfile.mkdtemp(prefix="rk-t7a.")
    lab = os.path.join(d, "labels.tsv")
    shutil.copyfile(FX / "root/re/labels.tsv", lab)
    t = _ntw(labels=lab)
    assert nav.run(t, ["label", "0x401715", "first text"])[0] == "00401710\tfirst text"
    assert nav.run(t, ["label", "0x401715", "second text"])[0] == "00401710\tsecond text"
    rows = [ln for ln in open(lab, encoding="utf-8").read().splitlines() if ln.split("\t")[0] == "00401710"]
    assert rows == ["00401710\tsecond text"], rows


def test_eu5_card_smoke():
    if os.environ.get("RK_SKIP_GHIDRA") and not Path(os.path.expanduser("~/ghidra_proj149/tree")).exists():
        return
    t = T.load("eu5-1.4.9")
    if not t.exe.exists():
        return
    ix = nav.Index(t)
    a = 0x147ec6750                            # first caller in tree/calls.tsv
    c = nav.card(ix, a)
    assert c.startswith(f"== {a:08x} ") and "calls:" in c, c[:400]
    assert re.search(r"^  14[0-9a-f]{7} [KSDUL] ", c, re.M)


N15_CHILD = r'''
import os, sys, time
sys.path[:0] = [sys.argv[1], os.path.join(sys.argv[1], "tests")]
import test_nav as N
from rekit import nav
w, lab, d = int(sys.argv[2]), sys.argv[3], sys.argv[4]
ix = nav.Index(N._ntw(labels=lab))          # each process reads the file once, then writes 25 labels from its index
open(os.path.join(d, f"ready{w}"), "w").close()
while not os.path.exists(os.path.join(d, "go")):
    time.sleep(0.002)
for i in range(25):
    a = 0x20000000 + (w * 25 + i) * 0x10
    nav.set_label(ix, a, f"worker {w} label {i}")
    assert ix.labels[a] == f"worker {w} label {i}"
'''


def test_label_concurrent_writers_merge():
    """N15: 8 processes add 25 labels each to one labels file at the same time; all 200 survive and the header stays."""
    import subprocess
    import sys
    import time
    root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as d:
        lab = os.path.join(d, "labels.tsv")
        shutil.copyfile(FX / "root/re/labels.tsv", lab)
        orig = open(lab, encoding="utf-8").read().splitlines()
        env = dict(os.environ, PYTHONPATH=str(root), RK_SKIP_GHIDRA="1")
        procs = [subprocess.Popen([sys.executable, "-c", N15_CHILD, str(root), str(w), lab, d], env=env,
                                  stderr=subprocess.PIPE) for w in range(8)]
        deadline = time.time() + 120
        while not all(os.path.exists(os.path.join(d, f"ready{w}")) for w in range(8)):
            assert time.time() < deadline and all(p.poll() is None for p in procs), "a writer died before the start"
            time.sleep(0.01)
        open(os.path.join(d, "go"), "w").close()
        for p in procs:
            _, err = p.communicate(timeout=300)
            assert p.returncode == 0, err.decode(errors="replace")[-800:]
        lines = open(lab, encoding="utf-8").read().splitlines()
    assert lines[0] == orig[0], f"header changed: {lines[0]!r}"
    got = {int(x.split("\t")[0], 16): x.split("\t", 1)[1] for x in lines[1:] if x and not x.startswith("#")}
    want = {0x20000000 + (w * 25 + i) * 0x10: f"worker {w} label {i}" for w in range(8) for i in range(25)}
    lost = sorted(a for a in want if got.get(a) != want[a])
    assert not lost, f"{len(lost)} of 200 labels lost or wrong, e.g. {[(f'{a:x}', want[a]) for a in lost[:3]]}"
    kept = [x for x in orig[1:] if x]
    assert all(x in lines for x in kept), "fixture labels were dropped"


# Q3: nav callers on 0x14809f3c0 against the direct E8 calls found by disassembly (each site is an instruction start
# with E8 and its rel32 lands on the target). scan refs also reports 0x147f35be0 and 0x14809f320 for this target; both
# are false hits (the disp32 sits inside another instruction), so nav callers must not list them.
Q3_CALLERS = [0x1427c9f50, 0x14300cef0, 0x143eacac0, 0x1440f90b0, 0x1440fe610, 0x1440ff7c0, 0x144106dc0, 0x14410d680,
              0x144113380, 0x144114850, 0x144119c90, 0x144122740, 0x144128050, 0x144129a80, 0x144129f00, 0x14412eb70,
              0x14412eff0, 0x1497849a0, 0x149786e50, 0x149787e00]


def test_eu5_callers_0x14809f3c0():
    t = T.load("eu5-1.4.9")
    if not t.exe.exists():
        return
    from rekit.pe import for_target
    if not (t.work_dir() / f"calls_e8_{(t.md5 or for_target(t).md5)}.npz").exists():
        return
    ix = nav.Index(t)
    got = [int(l.split()[0], 16) for l in nav.callers(ix, 0x14809f3c0).splitlines()]
    assert got == Q3_CALLERS, [f"{a:x}" for a in got]
    assert 0x147f35be0 not in got and 0x14809f320 not in got
