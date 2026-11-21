"""T2b: rekit.scan.entfield and lua_tables against the old scripts' goldens (tests/golden/t2/README_entfield.md,
tests/golden/t2/README.md). lua_tables also runs on eu5 (64-bit path)."""
from pathlib import Path

from rekit import scan as S
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t2"
FIELDS = [0x4, 0x8, 0xc, 0x10, 0x34, 0x38, 0x3c, 0x40]   # the field set the entfield golden was captured with


def ntw():
    return for_target(T.load("ntw-1.3.0"))


def eu5():
    return for_target(T.load("eu5-1.4.9"))


def _lines(name):
    return [s.rstrip("\n") for s in open(G / name) if s.strip()]


def test_entfield_ntw():
    assert S.entfield(ntw(), 0x1e8, FIELDS) == _lines("ntw_entfield.txt")


def test_entfield_calls_ntw():
    assert S.entfield(ntw(), 0x1e8, [0x34, 0x38, 0x3c], calls=True) == _lines("ntw_entfield_calls.txt")


def test_lua_tables_ntw():
    assert S.lua_tables(ntw()) == _lines("ntw_lua_tables.txt")


def test_lua_tables_eu5_64bit():
    out = S.lua_tables(eu5())
    assert isinstance(out, list)
