"""T8a: rekit.typed.merge_fields against golden output captured from ntw-ai-bridge tools/fields_merge.py."""
import tempfile
from pathlib import Path
from rekit.typed import merge_fields

G = Path(__file__).parent / "golden"


def test_merge_fields():
    with tempfile.TemporaryDirectory() as tmp:
        summary = merge_fields(G / "fixtures/t8a", tmp)
        for name in ("fields.tsv", "conflicts.txt", "verified.txt"):
            got = (Path(tmp) / name).read_bytes()
            want = (G / "t8a" / name).read_bytes()
            assert got == want, f"{name} differs from golden"
    want = (G / "t8a/stdout.txt").read_text(encoding="utf-8")
    assert summary + "\n" == want, summary
