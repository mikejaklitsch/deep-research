"""N1: EU5 written notes count in the known guard, run on the frozen N16 fixture (tests/golden/fixtures/n16): a notes
folder of short invented notes and a copy of targets/eu5-1.4.9.toml that points notes and mention_files at it. The
fixture holds 0x147ec6750 on 6 lines, 0x1482534d0 on 1 line and never 0x147edc0b0, so nav.known, the wave guard and the
known hook are checked against fixed counts. One smoke test stays on the real target: its notes folders must exist and
nav known 0x147ec6750 must return at least one line (skipped when the folders are missing)."""
import contextlib
import dataclasses
import os
import tempfile
from pathlib import Path

from rekit import known_hook as H, nav, target as T, waves

FX_TARGETS = Path(__file__).parent / "golden/fixtures/n16/targets"
FX_NOTES = Path(__file__).parent / "golden/fixtures/n16/notes"


@contextlib.contextmanager
def _targets_dir(d):
    old = os.environ.get("RK_TARGETS_DIR")
    os.environ["RK_TARGETS_DIR"] = str(d)
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("RK_TARGETS_DIR", None)
        else:
            os.environ["RK_TARGETS_DIR"] = old


def _eu5():
    with _targets_dir(FX_TARGETS):
        return T.load("eu5-1.4.9")


def test_known_eu5_notes_point_at_the_fixture():
    t = _eu5()
    notes = [str(p) for p in t.notes_dirs()]
    assert notes == [str(FX_NOTES)], notes


def test_known_eu5_fixture_counts():
    t = _eu5()
    ix = nav.Index(t)
    assert len(nav.known(ix, 0x147ec6750)) == 6
    assert len(nav.known(ix, 0x1482534d0)) == 1
    assert nav.known(ix, 0x147edc0b0) == []


def test_known_eu5_wave_guard_skips_known_only():
    guard = waves.known_guard(_eu5())
    assert guard("0x147ec6750") is not None
    assert guard("0x147edc0b0") is None


def test_known_eu5_hook_context_names_the_block():
    t = _eu5()
    text = H.context("FUN_147ec6750", [t], set())
    assert "KNOWN 147ec6750: 6 line(s)" in text, text[:300]


def test_known_eu5_ai_notes_are_found():
    # a new eu5-ai-*.md in a notes dir is a known source: written to a temp dir, not the fixture, so the fixture counts
    # stay fixed
    t = _eu5()
    with tempfile.TemporaryDirectory(prefix="rk-n1-notes.") as d:
        Path(d, "eu5-ai-probe.md").write_text("probe of FUN_147edc0b0 from the test\n", encoding="utf-8")
        t2 = dataclasses.replace(t, data=dict(t.data, notes=[d]))
        hits = nav.known(nav.Index(t2), 0x147edc0b0)
    assert "eu5-ai-probe.md" in [h[0] for h in hits], hits


def test_known_eu5_real_target_smoke():
    # the one live test: the real target's notes folders exist and nav known finds the block
    with _targets_dir(T.ROOT / "targets"):
        t = T.load("eu5-1.4.9")
    missing = [str(p) for p in t.notes_dirs() if not p.is_dir()]
    if missing:
        print(f"SKIP real EU5 notes folders missing: {missing}")
        return
    assert len(nav.known(nav.Index(t), 0x147ec6750)) >= 1
