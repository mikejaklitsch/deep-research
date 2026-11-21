"""T10b-2 goldens: rekit.judge.replay against the old ntw-ai-bridge tools/replay.py (commands in golden/t10b2/README).
The replay only reads the bridge (registry, recordings, kernel binary); nothing is written there."""
import json
from pathlib import Path

from rekit import target as T
from rekit.judge import replay

GOLD = Path(__file__).parent / "golden/t10b2"
RUNS = {"7ee750": "chaos10_1106_073820", "7ec560": "chaos60_1106_151603", "55adb0": "chaos10_1106_070234",
        "5f3790": "chaos80_1106_161028", "68d970": "chaos10_1106_113303"}


def _check(addr):
    t = T.load("ntw-1.3.0")
    out = replay.replay(t, addr, [t.data_path("recordings") / RUNS[addr]], split="all")
    want = json.loads((GOLD / f"{addr}.json").read_text())
    assert out == want, {k: (out.get(k), want.get(k)) for k in set(out) | set(want) if out.get(k) != want.get(k)}
    assert replay.verdict(out) == "PASS"


def test_replay_7ee750():
    _check("7ee750")


def test_replay_7ec560():
    _check("7ec560")


def test_replay_55adb0():
    _check("55adb0")


def test_replay_5f3790():
    _check("5f3790")


def test_replay_68d970():
    _check("68d970")
