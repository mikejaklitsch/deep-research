"""T6a: rekit.rtti against goldens captured from the old offline scripts (eu5-1.4.9, x64) and an independent by-hand
check (ntw-1.3.0, x86). See tests/golden/t6a/README.md for the commands."""
import re
from pathlib import Path

from rekit import rtti as R
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t6a"
EU5_BASE = 0x140000000
CAP = 30                                    # slot cap used for bench_rtti_classes.txt
_cache = {}


def _eu5():
    if "eu5" not in _cache:
        _cache["eu5"] = for_target(T.load("eu5-1.4.9"))
    return _cache["eu5"]


def _ntw():
    if "ntw" not in _cache:
        _cache["ntw"] = for_target(T.load("ntw-1.3.0"))
    return _cache["ntw"]


def _key(decorated):
    return decorated[4:-2]                  # ".?AVCJominiTrigger@@" -> "CJominiTrigger"


def _golden_classes():
    """{key: [(vtable VA, [slot VA])]} from the bench rtti.py output (RVAs in the file)."""
    out = {}
    for line in (G / "bench_rtti_classes.txt").read_text().splitlines():
        parts = line.split()
        vt = EU5_BASE + int(parts[2], 16)
        slots = [EU5_BASE + int(tok.split(":")[1], 16) for tok in parts[3:]]
        out.setdefault(_key(parts[0]), []).append((vt, slots))
    return out


def test_classes_golden():
    """Every vtable the old script found for the 5 classes, with the same slots (up to its 30-slot cap)."""
    pe = _eu5()
    for key, want in _golden_classes().items():
        got = R.vtable(pe, key)
        assert sorted(v for v, _ in got) == sorted(v for v, _ in want), (key, got and [hex(v) for v, _ in got])
        for vt, w in want:
            mine = dict(got)[vt]
            assert mine[:len(w)] == w, (key, hex(vt))
            assert len(w) == CAP or len(mine) == len(w), (key, hex(vt), len(mine), len(w))


def test_classes_index_contains_golden_names():
    idx = R.classes(_eu5())
    for key, want in _golden_classes().items():
        assert key in idx and set(idx[key]) >= {v for v, _ in want}, key


def test_owners_golden_complete():
    """pp fn_owner.py output (complete list per function) equals owners() exactly; the scorer has none."""
    pe = _eu5()
    cur, got = None, {}
    for line in (G / "pp_fn_owner_functions.txt").read_text().splitlines():
        if line.startswith("== "):
            cur = EU5_BASE + int(line[3:], 16)
            got[cur] = []
        elif line.startswith("slot "):
            m = re.match(r"slot (\d+) of vtable (0x[0-9a-f]+): \.\?A[VU](.*)@@$", line)
            got[cur].append((_key(".?AV" + m.group(3) + "@@"), EU5_BASE + int(m.group(2), 16), int(m.group(1))))
    assert got[EU5_BASE + 0x7ec6750] == []
    for fva, want in got.items():
        mine = R.owners(pe, fva)
        assert mine == want, (hex(fva), len(mine), len(want), mine[:2], want[:2])


def test_owners_bench_prefix():
    """bench vtname.py prints the first 6 hits in file order; the same prefix comes out of owners()."""
    pe = _eu5()
    cur, shown = None, {}
    for line in (G / "bench_vtname_owners.txt").read_text().splitlines():
        if not line.startswith(" "):
            cur = EU5_BASE + int(line.split(":")[0], 16)
            shown[cur] = []
        else:
            m = re.search(r"slot (\d+) of vtable at (0x[0-9a-f]+)\s+class \.\?A[VU](.*)@@", line)
            shown[cur].append((_key(".?AV" + m.group(3) + "@@"), EU5_BASE + int(m.group(2), 16), int(m.group(1))))
    for fva, want in shown.items():
        assert R.owners(pe, fva)[:len(want)] == want, hex(fva)


def test_pp_crash_rtti_names():
    """pp crash/rtti.py names the class of each vtable; the index agrees."""
    idx = R.classes(_eu5())
    for line in (G / "pp_crash_rtti_vtables.txt").read_text().splitlines():
        rva, decorated = line.split()
        key, vt = _key(decorated), EU5_BASE + int(rva, 16)
        assert vt in idx[key], (key, hex(vt))


def test_x86_bad_alloc_by_hand():
    """ntw-1.3.0 (x86, absolute pointers): std::bad_alloc has one vtable with two slots; the by-hand reader agrees
    on the 7 vtables that hold ~std::bad_alloc's first slot 0x127085e (the function)."""
    pe = _ntw()
    text = (G / "ntw_x86_by_hand.txt").read_text().splitlines()
    col = re.search(r"vtable (0x[0-9a-f]+) slots \[(.*)\]", text[1])
    want_vt = int(col.group(1), 16)
    want_slots = [int(x.strip(" '"), 16) for x in col.group(2).split(",")]
    assert R.vtable(pe, "std::bad_alloc") == [(want_vt, want_slots)]
    assert R.vtable(pe, "bad_alloc@std") == [(want_vt, want_slots)]
    want = []
    for line in text[3:]:
        m = re.match(r"\s+slot (\d+) vtable (0x[0-9a-f]+) col 0x[0-9a-f]+ class \.\?A[VU](.*)@@", line)
        want.append((_key(".?AV" + m.group(3) + "@@"), int(m.group(2), 16), int(m.group(1))))
    assert R.owners(pe, 0x127085e) == sorted(want, key=lambda h: (h[1], h[2]))


def test_cache_roundtrip():
    """A cache file written once is read back and gives the same classes."""
    import tempfile
    pe = _ntw()
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "rtti.json"
        a = R.classes(pe, f)
        assert f.exists()
        assert R.classes(pe, f) == a


def test_vtable_bare_name():
    """A bare class name finds its one class (same vtables as the full name); a bare name shared by several classes
    raises ValueError that lists them."""
    if not T.load("eu5-1.4.9").exe.exists():
        print("skipped test_vtable_bare_name (no eu5-1.4.9 exe)")
        return
    pe = _eu5()
    want = R.vtable(pe, "CTickTask_AIEconomyMonthly@unity_ba2d86b8c6920c90ab0bf60bddaabe6f")
    assert want, "full name lost"
    assert R.vtable(pe, "CTickTask_AIEconomyMonthly") == want
    try:
        R.vtable(pe, "exception")
    except ValueError as e:
        assert "exception@std" in str(e) and "exception@boost" in str(e), str(e)
    else:
        raise AssertionError("bare name shared by several classes did not raise")


def test_owner_vtable_and_slot():
    """rtti owner on a vtable address names its class ('vtable'); on a slot function it names the class and slot;
    on an address that is neither it exits 1 with 'no owner found' on stderr."""
    import contextlib
    import io
    from rekit.cli import main
    if not T.load("eu5-1.4.9").exe.exists():
        print("skipped test_owner_vtable_and_slot (no eu5-1.4.9 exe)")
        return
    pe = _eu5()
    full = "CTickTask_AIEconomyMonthly@unity_ba2d86b8c6920c90ab0bf60bddaabe6f"
    vt, slots = R.vtable(pe, full)[0]
    assert R.vtables_at(pe, vt) == [(full, vt)]
    assert (full, vt, 0) in R.owners(pe, slots[0])

    def run(va):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["-t", "eu5-1.4.9", "rtti", "owner", hex(va)])
        return buf.getvalue().splitlines()
    assert f"{full} 0x{vt:x} vtable" in run(vt)
    assert f"{full} 0x{vt:x} 0" in run(slots[0])
    miss = 0x147f66d20                  # the large function's entry: a function, not a slot or a vtable
    assert not R.owners(pe, miss) and not R.vtables_at(pe, miss)
    try:
        run(miss)
    except SystemExit as e:
        assert e.code == 1
    else:
        raise AssertionError("owner of a non-owned address did not exit 1")
