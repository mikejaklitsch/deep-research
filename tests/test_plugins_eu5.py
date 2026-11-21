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
