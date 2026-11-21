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
