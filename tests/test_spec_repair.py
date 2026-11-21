"""T10b-3 goldens: rekit.judge.spec_repair against the old ntw-ai-bridge tools/spec_repair.py (commands in
golden/t10b3/spec_repair/README.md). Reads the bridge's registry and kernel binary only; the spec file is a temp copy."""
import tempfile
from pathlib import Path

from rekit import target as T
from rekit.judge import spec_repair

GOLD = Path(__file__).parent / "golden/t10b3/spec_repair"


def test_spec_repair_80dd80():
    t = T.load("ntw-1.3.0")
    xp = Path(tempfile.mkdtemp(prefix="sr_test_")) / "spec_extra.tsv"
    xp.write_text((GOLD / "spec_extra.before.tsv").read_text())
    new = spec_repair.run(t, "80dd80", [GOLD / "cases"], xp=xp)
    want = (GOLD / "expected_stdout.txt").read_text().splitlines()
    got = [" ".join(str(x) for x in n) for n in new]
    assert got == want, (got, want)
    assert xp.read_text() == (GOLD / "spec_extra.after.tsv").read_text()


def test_spec_repair_nothing_to_repair():
    t = T.load("ntw-1.3.0")
    xp = Path(tempfile.mkdtemp(prefix="sr_test_")) / "spec_extra.tsv"
    xp.write_text((GOLD / "spec_extra.after.tsv").read_text())
    assert spec_repair.run(t, "80dd80", [GOLD / "cases"], xp=xp) == []
    assert xp.read_text() == (GOLD / "spec_extra.after.tsv").read_text()
