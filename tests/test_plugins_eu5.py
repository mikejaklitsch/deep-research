"""T5b: rekit.plugins.eu5 equals the old tools' outputs (goldens in tests/golden/t5b/, see its README).
defines: 1.4.9 equals defines.py output; 1.4.0 gives no defines (the old script has no pre-1.4.1 pattern).
modifier_globals: 1.4.9 equals modnames.py output."""
import json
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
