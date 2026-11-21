"""T5b: rekit.plugins.ntw equals the old ntw-ai-bridge scripts' outputs (goldens and commands in
tests/golden/t5b_ntw/README.md). Map and decompiled C inputs are the frozen copies in that folder."""
from pathlib import Path

from rekit import pe as PE, target as T
from rekit.plugins import ntw as N

G = Path(__file__).parent / "golden/t5b_ntw"
FUNCS = [0x584020, 0x53bc70, 0x53cbd0, 0x53c720, 0x53e450, 0x53bb40, 0x53b970, 0x53b7b0, 0x53bc20]


def _pe():
    return PE.for_target(T.load("ntw-1.3.0"))


def _golden(name):
    return (G / name).read_text(encoding="utf-8")


def _lines(lines):
    return "\n".join(lines) + "\n"


def test_kvmap():
    pe = _pe()
    for name, start, end in (("fatigue", 0xf41d00, 0xf41f82), ("morale", 0xf41f90, 0xf424ae),
                             ("rules", 0xf42950, 0xf433d6)):
        assert _lines(N.kvmap(pe, start, end)) == _golden(f"kvmap_{name}.txt"), name


def test_kvannot():
    assert N.kvannot(_pe(), [G / "kvmap_morale.txt"], FUNCS, G / "in") == _golden("kvannot_morale.txt")


def test_animnames():
    tb = N.anim_table(_pe())
    assert _lines(f"{k} {hex(k)} {v}" for k, v in sorted(tb.items())) == _golden("anim_all.txt")
    assert _lines(f"{k} {hex(k)} {v}" for k, v in sorted(tb.items()) if "IDLE" in v) == _golden("anim_idle.txt")
    assert _lines(f"{k} {hex(k)} {tb.get(k)}" for k in (0x1fa, 0, 3, 1000, 99999)) == _golden("anim_ids.txt")


def test_kvrefs():
    assert _lines(N.kvrefs(_pe(), N.slot_dict(G / "kvmap_rules.txt"))) == _golden("kvrefs_rules.txt")


def test_kvtypes():
    assert _lines(N.kvtypes(_pe(), N.slot_dict(G / "kvmap_morale.txt"), FUNCS)) == _golden("kvtypes_morale.txt")


def test_kvchain():
    assert _lines(N.kvchain(_pe(), N.slot_dict(G / "kvmap_morale.txt"), [0x6c])) == _golden("kvchain_morale_6c.txt")
