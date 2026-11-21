"""T7d: rekit.plugins.eu5.card_text equals the old tools/eu5re/card.py output (goldens in tests/golden/t7d/, see its
README). RK_SKIP_GHIDRA=1 skips a case whose decompile is not cached."""
import json
import os
import re
from pathlib import Path

from rekit import target as T
from rekit.plugins import eu5 as E

G = Path(__file__).parent / "golden/t7d"


MODIFIER_NOTE = re.compile(r"/\*modifier [^*]*\*/")   # T5b modifier id names; the old .ann.c predates them


def _check(addr, cases, golden, modifiers=False):
    t = T.load("eu5-1.4.9")
    if os.environ.get("RK_SKIP_GHIDRA") and not (t.gpath("out") / f"f_{addr:x}.c").exists():
        return
    import difflib
    got = E.card_text(t, [addr], cases)
    if modifiers:
        got = MODIFIER_NOTE.sub("", got)
    want = (G / golden).read_text(encoding="utf-8")
    assert got == want, "\n".join(list(difflib.unified_diff(want.splitlines(), got.splitlines(), "golden", "got",
                                                           lineterm=""))[:40])


def test_card_scorer_147ec6750():
    _check(0x147ec6750, {}, "card_147ec6750.txt", modifiers=True)


def test_card_lambda_148220f00():
    _check(0x148220f00, json.loads((G / "cases_148220f00.json").read_text(encoding="utf-8")), "card_148220f00.txt")
