"""T11b: the deduplicated probe copies match INDEX.md, and every original probe is listed there."""
import hashlib
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBES = ROOT / "targets/eu5-1.4.9/probes"
INDEX = PROBES / "INDEX.md"
SUL = Path("/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods/"
           "Specialized Urban Locations Development/tools")
SRC_DIRS = [ROOT / "tools/eu5re/probes", ROOT / "tools/frida", SUL / "ai_build_sim/hook", SUL / "frida_bench"]


def md5(p):
    return hashlib.md5(p.read_bytes()).hexdigest()


def originals():
    out = []
    for d in SRC_DIRS:
        for root, _, files in os.walk(d):
            out += [Path(root) / f for f in files if Path(f).suffix in (".js", ".c")]
    return sorted(out)


def kept():
    return sorted(q for q in PROBES.rglob("*") if q.is_file() and q.suffix in (".js", ".c"))


def test_index_lists_every_original():
    text = INDEX.read_text(encoding="utf-8")
    missing = [str(p) for p in originals() if md5(p) not in text or str(p) not in text]
    assert originals(), "no original probes found"
    assert not missing, f"originals missing from INDEX.md: {missing}"


def test_kept_files_match_index():
    text = INDEX.read_text(encoding="utf-8")
    files = kept()
    bad = [q.relative_to(ROOT).as_posix() for q in files
           if f"| `{q.relative_to(ROOT).as_posix()}` | {md5(q)} |" not in text]
    rows = sum(1 for line in text.splitlines() if line.startswith("| `targets/"))
    assert files, "no kept probe files found"
    assert not bad, f"kept files whose md5 does not match INDEX.md: {bad}"
    assert rows == len(files), f"INDEX.md has {rows} rows for {len(files)} kept files"
