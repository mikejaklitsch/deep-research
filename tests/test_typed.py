"""T8a: rekit.typed.merge_fields against golden output captured from ntw-ai-bridge tools/fields_merge.py."""
import tempfile
from pathlib import Path
from rekit import target as T
from rekit.pe import for_target
from rekit.typed import merge_fields, load_vtable_map, vtable_show, write_vtable_sigs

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


def test_vtable_sigs():
    pe = for_target(T.load("ntw-1.3.0"))
    vt = load_vtable_map(T.ROOT / "targets/ntw-1.3.0/vtable_structs.tsv")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "sigs_vtable.tsv"
        summary = write_vtable_sigs(pe, vt, out)
        assert out.read_bytes() == (G / "t8b/sigs_vtable.tsv").read_bytes(), "sigs_vtable.tsv differs from golden"
    want = (G / "t8b/vtables_stdout.txt").read_bytes().decode("utf-8")
    assert summary + "\n" == want, summary
    want = (G / "t8b/vtables_show.txt").read_bytes().decode("utf-8")
    assert vtable_show(pe, vt) == want, "show text differs from golden"
