"""T5b: rekit.plugins.eu5 equals the old tools' outputs (goldens in tests/golden/t5b/, see its README).
defines: 1.4.9 equals defines.py output; 1.4.0 gives no defines (the old script has no pre-1.4.1 pattern).
modifier_globals: 1.4.9 equals modnames.py output."""
import json
from functools import lru_cache
from pathlib import Path

from rekit import pe as PE, target as T
from rekit.plugins import eu5 as E

G = Path(__file__).parent / "golden/t5b"


def _golden(name):
    return json.loads((G / name).read_text(encoding="utf-8"))


def test_defines_149():
    assert E.defines(PE.for_target(T.load("eu5-1.4.9"))) == _golden("defines_149.json")


def test_defines_140_pre_141_pattern_absent():
    assert E.defines(PE.for_target(T.load("eu5-1.4.0"))) == _golden("defines_140.json") == {}


def test_modifier_globals_149():
    assert E.modifier_globals(PE.for_target(T.load("eu5-1.4.9"))) == _golden("modifier_globals_149.json")


def test_hidden_defines_149():
    t = T.load("eu5-1.4.9")
    assert E.hidden_defines(PE.for_target(t), t.data_path("vanilla_game")) == _golden("hidden_defines_149.json")["hidden"]


def test_define_value_map_140_pre_141_pattern():
    # Golden: the old define_values_140.json (RVA keys). One value global the old script found is not reached by the
    # first 8 slots of its class here; every other golden name is present.
    t = T.load("eu5-1.4.0")
    pe = PE.for_target(t)
    got = E.define_value_map(pe, T.load("eu5-1.4.9").data_path("vanilla_game"))
    gold = {hex(int(k, 16) + pe.base): v for k, v in _golden("define_values_140.json").items()}
    assert [k for k in gold if k not in got] == ["0x1493cd4a5"]
    assert all(set(v) <= set(got[k]) for k, v in gold.items() if k in got)


def test_define_value_149_ai_local_population_capacity():
    # The old script counted refs from its own xref index (fixed 5-byte instruction ends) and attributed some refs
    # through pdata alone: three globals differ by one ref, and one function start (0x1437fc070) is found only here.
    got = E.define_value(PE.for_target(T.load("eu5-1.4.9")), "NAI", "AI_LOCAL_POPULATION_CAPACITY_UTILITY")["globals"]
    want = _golden("define_value_149_NAI_AI_LOCAL_POPULATION_CAPACITY_UTILITY.json")["globals"]
    assert set(got) == set(want)
    for k, w in want.items():
        assert abs(got[k]["refs"] - w["refs"]) <= 1, k
        assert set(w["funcs"]) <= set(got[k]["funcs"]), k


def test_cli_defines_text():
    rows = E.defines_text(PE.for_target(T.load("eu5-1.4.9")), "AI_LOCAL_POPULATION_CAPACITY")
    assert rows and all(r.startswith("0x") and "\t" in r for r in rows)
    assert any(r.endswith("NAI.AI_LOCAL_POPULATION_CAPACITY_UTILITY") for r in rows), rows[:3]


def test_cli_modifier_text():
    gold = _golden("modifier_globals_149.json")
    k, v = next(iter(gold.items()))
    t = T.load("eu5-1.4.9")
    pe = PE.for_target(t)
    assert E.modifier_text(pe, k, t) == [f"0x{k}\t{v}"]          # by address (cached table, as the CLI uses)
    assert E.modifier_text(pe, "0x" + k, t) == [f"0x{k}\t{v}"]
    by_name = E.modifier_text(pe, "accept", t)                   # by name substring, case-insensitive
    assert by_name and all("accept" in r.lower() for r in by_name)


def test_cli_define_value_text():
    t = T.load("eu5-1.4.9")
    lines = E.define_value_text(PE.for_target(t), "NAI", "AI_LOCAL_POPULATION_CAPACITY_UTILITY")
    gold = _golden("define_value_149_NAI_AI_LOCAL_POPULATION_CAPACITY_UTILITY.json")["globals"]
    got = {ln.split("\t")[0] for ln in lines if ln.startswith("0x")}
    assert got == set(gold)
    assert any(ln.startswith("vtable 0x") for ln in lines)


def test_cli_define_value_text_truncates_funcs():
    pe = PE.for_target(T.load("eu5-1.4.9"))
    live = E.define_value(pe, "NAI", "AI_LOCAL_POPULATION_CAPACITY_UTILITY")["globals"]
    short = E.define_value_text(pe, "NAI", "AI_LOCAL_POPULATION_CAPACITY_UTILITY")
    full = E.define_value_text(pe, "NAI", "AI_LOCAL_POPULATION_CAPACITY_UTILITY", full=True)
    assert any(len(g["funcs"]) > E.DEFINE_VALUE_FUNCS_SHOWN for g in live.values())
    for ln in short:
        if ln.startswith("0x") and "\tfuncs " in ln:
            va = ln.split("\t")[0]
            n = len(live[va]["funcs"])
            shown = ln.split("\tfuncs ")[1].split(" ... ")[0].split()
            assert len(shown) == min(n, E.DEFINE_VALUE_FUNCS_SHOWN)
            assert (" ... (+%d more)" % (n - 12) in ln) == (n > 12)
    assert sum(len(ln) for ln in short) < sum(len(ln) for ln in full)
    assert any(ln.startswith("vtable 0x") for ln in short)


def test_cli_hidden_defines_text():
    t = T.load("eu5-1.4.9")
    assert E.hidden_defines(PE.for_target(t), t.data_path("vanilla_game")) == _golden("hidden_defines_149.json")["hidden"]


@lru_cache(maxsize=1)
def _scorer_rows():
    return E.scorer_rows(T.load("eu5-1.4.9"))


def test_scorers_survey_readers():
    rows = _scorer_rows()
    addrs = {r["va"] for r in rows}
    assert 0x147ec6750 in addrs and 0x147edc0b0 in addrs
    assert 60 <= len(rows) <= 100, len(rows)           # exact count: 77 readers of ai_debug on 1.4.9


def test_scorers_tasks_leave_known():
    tasks = E.scorer_tasks(_scorer_rows())
    assert "147ec6750" not in tasks                    # described in notes (mark K)
    assert len(tasks) == len([r for r in _scorer_rows() if r["kind"] == "scorer" and r["mark"] != "K"])


def test_scorers_grep():
    lines = E.scorer_text(_scorer_rows(), "Estimated Utility from taxbase")
    assert [ln.split()[0] for ln in lines] == ["147edc0b0"]


def test_scorers_kind_classes():
    """Each row has one class; the 1.4.9 survey splits 14 scorer, 19 stub, 44 other. Interface rows (UPGRADE_BUILDING_CTRL,
    VOTE_CURRENT_THOUGHT) are other; a stub has size under 64 or no function start; no stub holds a utility string."""
    rows = _scorer_rows()
    counts = {k: sum(r["kind"] == k for r in rows) for k in E.SCORER_KINDS}
    assert counts == {"scorer": 14, "stub": 19, "other": 44}, counts
    assert sum(counts.values()) == len(rows)
    assert all(r["kind"] == "stub" for r in rows if r["size"] < 64)
    lines = E.scorer_text(rows, kind="stub")
    assert len(lines) == 19 and all(ln.endswith("stub") for ln in lines)
    assert all(ln.endswith(r["kind"]) for ln, r in zip(E.scorer_text(rows), rows))
