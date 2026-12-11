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
    # No case file: the SCORER card, not the LAMBDA golden (card_147ec6750.txt predates the scorer card)
    t = T.load("eu5-1.4.9")
    if os.environ.get("RK_SKIP_GHIDRA") and not (t.gpath("out") / "f_147ec6750.c").exists():
        return
    got = E.card_text(t, [0x147ec6750], {})
    assert got.count("\nSCORER 147ec6750 ") == 1 and "LAMBDA" not in got
    assert "parts: " in got and "ai_debug gate: line 286:" in got


def test_card_scorer_147edc0b0():
    t = T.load("eu5-1.4.9")
    if os.environ.get("RK_SKIP_GHIDRA") and not (t.gpath("out") / "f_147edc0b0.c").exists():
        return
    got = E.card_text(t, [0x147edc0b0], {})
    assert "LAMBDA" not in got and "SCORER 147edc0b0" in got
    assert "Estimated Utility from taxbase/pop" in got
    assert "NAI.AI_ROAD_TAX_ESTIMATE_MULTIPLIER" in got
    assert [ln for ln in got.splitlines() if ln.startswith("callers (")] == ["callers (3):"]
    # The part count follows the decompile and the labels, so check only that the hint agrees with itself.
    assert re.search(r"parts: (\d+) \(rk nav show 147edc0b0 --part N, N = 1\.\.\1\)", got), got[:300]


def test_card_lambda_148220f00():
    _check(0x148220f00, json.loads((G / "cases_148220f00.json").read_text(encoding="utf-8")), "card_148220f00.txt")
