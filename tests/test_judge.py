"""T10a: rekit.judge on the saved snapshot cases. Golden: the old tools/eu5re/win/replay.py verdicts for the 133 SUL
kernels on the same cases (tests/golden/t10a/README.md)."""
import json
import re
import tempfile
import types
from pathlib import Path

from rekit import target as T
from rekit.judge import cases as C, kernel_lib
from rekit.judge.core import judge, line, load_kernels, run_cases
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t10a"
KERNELS = Path("/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods/"
               "Specialized Urban Locations Development/tools/ai_build_sim/lambdas")
_T = T.load("eu5-1.4.9")
CASES = _T.data_path("cases")


def _golden():
    """{addr: (verdict, pass, n, kind, capture_match, constant_p)} from the old judge's output."""
    old = json.load(open(G / "old.json"))
    out = {}
    for ln in open(G / "verdicts.txt"):
        m = re.match(r"(\S+) (\w+) (\d+)/(\d+) kind (\S+) capture_match (\d+)/", ln)
        addr, tag = m[1], m[2]
        e = old[addr[2:]]
        verdict = "WEAK" if tag == "PASS" and " WEAK " in ln else tag
        out[addr] = (verdict, int(m[3]), int(m[4]), m[5], int(m[6]), e["constant_p"])
    return out


def _check(res):
    gold = _golden()
    assert len(gold) == 133 and set(res) == set(gold), set(res) ^ set(gold)
    bad = [line(e) for a, e in res.items()
           if (e["verdict"], e["pass"], e["n"], str(e["kind"]), e["capture_match"], e["constant_p"]) != gold[a]]
    assert not bad, bad[:5]


def test_133_kernels_emulated_truth():
    """Every SUL kernel gets the old judge's verdict (74 PASS, 59 WEAK) with the real lambda run in the emulator."""
    res = run_cases(CASES, KERNELS, for_target(_T))
    _check(res)
    assert sum(e["verdict"] == "PASS" for e in res.values()) == 74


def test_133_kernels_recorded_truth():
    """Same verdicts when the truth is the value the snapshot handler recorded."""
    _check(run_cases(CASES, KERNELS, for_target(_T), truth="recorded"))


def test_fail_and_missing_input():
    pe = for_target(_T)
    rows = list(C.read_rows(CASES / "14820f260.jsonl"))
    wrong = types.SimpleNamespace(run=lambda x, a: [12345, 0, 0, 0, 0])
    far = types.SimpleNamespace(run=lambda x, a: [x.q(0x10000000000)])
    assert judge(rows, {"14820f260": wrong}, pe)["14820f260"]["verdict"] == "FAIL"
    e = judge(rows, {"14820f260": far}, pe)["14820f260"]
    assert e["verdict"] == "missing_input" and e["missing"] == e["n"] == 6, line(e)
    assert judge(rows, {}, pe)["14820f260"]["errors"][0] == "no kernel"


def test_split_rebuilds_case_files():
    """Splitting the rows of three case files (a lambda, a callback curve, a vcall) rebuilds those files and their
    index.json entries."""
    out = Path(tempfile.mkdtemp(prefix="rk-t10a-split."))
    names = ["14820f260", "14819bf80", "1482157f0"]
    cap = out / "capture.jsonl"
    with open(cap, "w") as f:
        for a in names:
            for r in C.read_rows(CASES / f"{a}.jsonl"):
                f.write(json.dumps(r) + "\n")
    got = C.split([cap], out / "cases")
    assert got == {a: 6 for a in names}
    idx, new = json.load(open(CASES / "index.json")), json.load(open(out / "cases/index.json"))
    for a in names:
        assert new[a] == idx[a]
        assert list(C.read_rows(out / f"cases/{a}.jsonl")) == list(C.read_rows(CASES / f"{a}.jsonl"))


def test_kernel_lib_names():
    """kernel_lib gives kernels every name the old lambdas/lib.py gave (besides its os and sys imports)."""
    want = {"FX", "mul_fx", "div_fx", "to_1e5", "mul_1e5", "from_1e5", "pow_fx", "log2_fx", "I64_MAX", "I64_MIN",
            "s64", "cdiv", "M64", "u64", "hi_u", "hi_s", "modifier_value", "good_share"}
    assert want <= set(dir(kernel_lib))
    # the live SUL folder grows (235 kernels on 2026-11-23): the 133 golden kernels must be there, others may be
    assert set(_golden()) <= set(load_kernels(KERNELS))
