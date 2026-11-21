"""T10b-3: rekit.judge.seen against the goldens from the old tools/seen.py (ntw-1.3.0 recordings, read in place)."""
from pathlib import Path
from rekit import target as T
from rekit.judge.seen import text

GOLD = Path(__file__).parent / "golden/t10b3/seen"


def _gold(name):
    return (GOLD / name).read_text(encoding="utf-8")


def test_seen_list_golden():
    t = T.load("ntw-1.3.0")
    assert text(t, "7ee750", "rv5before_1109_145827,rv5after_1109_150319") == _gold("seen_7ee750_list.txt")
    assert text(t, "7ec560", "chaos60_1106_151603") == _gold("seen_7ec560_list.txt")


def test_seen_paths_golden():
    t = T.load("ntw-1.3.0")
    assert text(t, "7ee750", "rv5before_1109_145827,rv5after_1109_150319", ["ecx/34", "arg0", "nope"]) == \
        _gold("seen_7ee750_paths.txt")
    assert text(t, "7ec560", "chaos60_1106_151603", ["ecx/0", "arg2"]) == _gold("seen_7ec560_paths.txt")
