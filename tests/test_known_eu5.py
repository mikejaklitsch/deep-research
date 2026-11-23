"""N1: EU5 written notes count in the known guard. Runs on the real eu5-1.4.9 target: the SUL ai_build_sim folder, the
.dev-mods/references folder and targets/eu5-1.4.9 are [data] notes, so nav.known, the wave guard and the known hook see
what is already decoded (0x147ec6750 has 6 lines, 0x1482534d0 has 1, 0x147edc0b0 has none)."""
import dataclasses
import tempfile
from pathlib import Path

from rekit import known_hook as H, nav, target as T, waves

MOD = Path("/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods")
SUL = MOD / "Specialized Urban Locations Development/tools/ai_build_sim"
REFS = MOD / "references"


def _eu5():
    return T.load("eu5-1.4.9")


def test_known_eu5_notes_cover_sul_and_references():
    t = _eu5()
    notes = [str(p) for p in t.notes_dirs()]
    assert str(SUL) in notes, notes
    assert str(REFS) in notes, notes
    assert str(T.ROOT / "targets/eu5-1.4.9") in notes, notes


def test_known_eu5_real_target_counts():
    t = _eu5()
    ix = nav.Index(t)
    assert len(nav.known(ix, 0x147ec6750)) >= 6
    assert len(nav.known(ix, 0x1482534d0)) >= 1


def test_known_eu5_wave_guard_skips_known_only():
    guard = waves.known_guard(_eu5())
    assert guard("0x147ec6750") is not None
    assert guard("0x147edc0b0") is None


def test_known_eu5_hook_context_names_the_block():
    t = _eu5()
    text = H.context("FUN_147ec6750", [t], set())
    assert "KNOWN 147ec6750: 6 line(s)" in text, text[:300]


def test_known_eu5_ai_notes_are_found():
    # a new eu5-ai-*.md in a notes dir is a known source: written to a temp dir, since the references folder is
    # shared with agents writing tonight
    t = _eu5()
    with tempfile.TemporaryDirectory(prefix="rk-n1-notes.") as d:
        Path(d, "eu5-ai-probe.md").write_text("probe of FUN_147edc0b0 from the test\n", encoding="utf-8")
        t2 = dataclasses.replace(t, data=dict(t.data, notes=[d]))
        hits = nav.known(nav.Index(t2), 0x147edc0b0)
    assert "eu5-ai-probe.md" in [h[0] for h in hits], hits
