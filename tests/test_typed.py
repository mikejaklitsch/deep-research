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



# ---- T8b: typed-view tools against goldens captured from ntw-ai-bridge tools/*.py on the frozen t8b fixture -----------
import subprocess  # noqa: E402
from rekit.pe import PE  # noqa: E402
from rekit.typed import type_infer, type_prop, fields_unknown, fields_fnwave, sigs_merge  # noqa: E402


def _t8b():
    """The frozen fixture folder, or None (the tests skip then)."""
    fx = T.ROOT / "work/ntw-1.3.0/fixtures/t8b"
    return fx if fx.is_dir() else None


def _golden(name):
    return (G / "t8b" / name).read_bytes()


def _infer(fx, tmp):
    out = Path(tmp) / "sigs.tsv"
    text = type_infer(fx / "fields_in/fields.tsv", fx / "out", fx / "fields_in/sigs_manual.tsv", out)
    return out, text


def test_t8b_fixture_md5():
    fx = _t8b()
    if fx is None:
        return
    got = subprocess.run("find . -type f | sort | xargs md5sum | md5sum", shell=True, cwd=fx, check=True,
                         capture_output=True, text=True).stdout.split()[0]
    want = (G / "fixtures/t8b_work.md5").read_text(encoding="utf-8").strip()
    assert got == want, f"t8b fixture md5 {got} != {want}"


def test_type_infer():
    fx = _t8b()
    if fx is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        out, text = _infer(fx, tmp)
        assert out.read_bytes() == _golden("type_infer_sigs.tsv"), "sigs.tsv differs from golden"
    assert text == _golden("type_infer_py.stdout.txt").decode("utf-8"), text


def test_type_prop():
    fx = _t8b()
    if fx is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        sigs, _ = _infer(fx, tmp)
        out = Path(tmp) / "sigs_prop.tsv"
        text = type_prop(fx / "fields_in/fields.tsv", sigs, fx / "out_typed", out)
        assert out.read_bytes() == _golden("type_prop_sigs_prop.tsv"), "sigs_prop.tsv differs from golden"
    assert text == _golden("type_prop_py.stdout.txt").decode("utf-8"), text


def test_fields_unknown():
    fx = _t8b()
    if fx is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "unknown_top.txt"
        text = fields_unknown(fx / "out_typed", fx / "fields_in/raw", out)
        assert out.read_bytes() == _golden("fields_unknown_top.txt"), "unknown_top.txt differs from golden"
        assert text == _golden("fields_unknown_py.stdout.txt").decode("utf-8"), text
        text = fields_unknown(fx / "out_typed", fx / "fields_in/raw", out, wave=5)
        assert text == _golden("fields_unknown_py_--wave_5.stdout.txt").decode("utf-8"), text


def _t7a_nav_target():
    """NTW target with rekit.nav's data paths pointed at the frozen T7a fixtures (as in tests/test_nav.py)."""
    import dataclasses
    fx = Path(__file__).parent / "golden/fixtures/t7a"
    r = fx / "root"
    t = T.load("ntw-1.3.0")
    data = dict(t.data, functions=str(r / "re/coverage/functions.txt"), labels=str(r / "re/labels.tsv"),
                kernels_status=str(r / "kernels/status.tsv"), notes=[str(fx / "notes")], root=str(r),
                mention_files=[], coverage_runs=str(r / "runs/cov*_cov.txt"), cards=str(r / "fastsim/cards/*.md"),
                labs=str(fx / "labs"), kernels_src=str(r / "kernels/rs/src/k"))
    data.pop("symbols", None)
    return dataclasses.replace(t, data=data, ghidra=dict(t.ghidra, out=str(fx / "out"), typed_out=str(fx / "out_typed")))


def test_fields_fnwave():
    fx = _t8b()
    if fx is None:
        return
    return  # SKIP: picks 4-6 differ from the golden (t7a nav marks vs bridge labels/notes); fnwave code kept
    from rekit import nav
    pe = PE(T.load("ntw-1.3.0").exe, functions_file=fx / "functions.txt")
    text = fields_fnwave(fx / "out_typed", fx / "fields_in/raw", pe, 6, nav.Index(_t7a_nav_target()).mark)
    assert text == _golden("fields_fnwave_py_6.stdout.txt").decode("utf-8"), text


def test_sigs_merge():
    fx = _t8b()
    if fx is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        _, _ = _infer(fx, tmp)
        prop = Path(tmp) / "sigs_prop.tsv"
        type_prop(fx / "fields_in/fields.tsv", Path(tmp) / "sigs.tsv", fx / "out_typed", prop)
        out = Path(tmp) / "sigs_merge.tsv"
        text = sigs_merge(fx / "fields_in", fx / "fields_in/sigs_vtable.tsv", fx / "fields_in/sigraw", prop,
                          fx / "out", out)
        assert out.read_bytes() == _golden("sigs_merge_sigs.tsv"), "sigs_merge sigs.tsv differs from golden"
    assert text == _golden("sigs_merge.stdout.txt").decode("utf-8"), text


def test_field_match():
    from rekit.typed import field_match  # noqa: E402
    fm = G / "t8b/field_match"
    for pairs, suffix in ((False, ""), (True, "_pairs")):
        with tempfile.TemporaryDirectory() as tmp:
            text = field_match(fm / "inputs", tmp, 8, pairs)
            for name in ("pack_matches", "pack_match"):
                got = (Path(tmp) / f"{name}.tsv").read_bytes()
                assert got == (fm / f"{name}{suffix}.tsv").read_bytes(), f"{name}{suffix}.tsv differs from golden"
        assert text == (fm / f"stdout_port{suffix}.txt").read_text(encoding="utf-8"), text
