"""N1: EU5 written notes count in the known guard, run on the frozen N16 fixture (tests/golden/fixtures/n16): a notes
folder of short invented notes, an empty labels file, and a copy of targets/eu5-1.4.9.toml that points at them. The
tests read the fixture notes to find which lines name each address, and check that nav.known, the wave guard and the
known hook report exactly those lines. One smoke test stays on the real target: its notes folders must exist and
nav known 0x147ec6750 must return at least one line."""
import contextlib
import dataclasses
import os
import tempfile
from pathlib import Path

from local_data import need, need_target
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
    need(FX_TARGETS, FX_NOTES)
    with _targets_dir(FX_TARGETS):
        return T.load("eu5-1.4.9")


def test_known_eu5_notes_point_at_the_fixture():
    t = _eu5()
    notes = [str(p) for p in t.notes_dirs()]
    assert notes == [str(FX_NOTES)], notes


def _written(a):
    """(note file, line no) of every fixture note line that names the address as FUN_x or 0xx."""
    h = f"{a:x}"
    return sorted((f.name, n) for f in FX_NOTES.glob("*.md")
                  for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
                  if f"FUN_{h}" in line or f"0x{h}" in line)


def test_known_eu5_finds_every_written_line():
    ix = nav.Index(_eu5())
    for a in (0x147ec6750, 0x1482534d0, 0x147edc0b0):
        assert sorted(h[:2] for h in nav.known(ix, a)) == _written(a), hex(a)


def test_known_eu5_wave_guard_skips_known_only():
    guard = waves.known_guard(_eu5())
    assert guard("0x147ec6750") is not None
    assert guard("0x147edc0b0") is None


def test_known_eu5_hook_context_names_the_block():
    t = _eu5()
    text = H.context("FUN_147ec6750", [t], set())
    assert f"KNOWN 147ec6750: {len(_written(0x147ec6750))} line(s)" in text, text[:300]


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
        need_target("eu5-1.4.9")
        t = T.load("eu5-1.4.9")
    need(*t.notes_dirs())
    assert len(nav.known(nav.Index(t), 0x147ec6750)) >= 1
