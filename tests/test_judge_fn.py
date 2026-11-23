"""N7: rk judge fn, the function-call judge on generated cases (and snapshot rows), and the emulator fixes it needs.
Kernels: tests/golden/judge_fn (pow, the two ejudge false FAILs, the stability stepper, allowed maintenance)."""
import struct
import tempfile
from pathlib import Path

from rekit import target as T
from rekit.emu import NoReturn, for_target as emu_for
from rekit.judge import fn as F
from rekit.judge.core import load_kernel
from rekit.pe import for_target

K = Path(__file__).parent / "golden/judge_fn"
_PE = for_target(T.load("eu5-1.4.9"))


def _mutant(path, old, new):
    src = path.read_text()
    assert src.count(old) == 1, old
    d = tempfile.mkdtemp(prefix="rk-mut-")
    f = Path(d) / path.name
    f.write_text(src.replace(old, new))
    return load_kernel(f)


def test_pow_1000_cases_and_mutant():
    """Acceptance 1: pow 0x14819b1a0 passes 1000 generated cases; one-edit mutants fail."""
    p = K / "k_14819b1a0.py"
    e = F.judge_generated(load_kernel(p), _PE, 0x14819b1a0, 1000, seed=0)
    assert (e["verdict"], e["pass"], e["n"], e["invalid"]) == ("PASS", 1000, 1000, 0), F.line(e)
    assert e["distinct"] >= 500
    m = _mutant(p, "pow_fx(a.args[1], a.args[2])", "pow_fx(a.args[1], a.args[2] + 1)")
    assert F.judge_generated(m, _PE, 0x14819b1a0, 1000, seed=0, stop_on_fail=True)["verdict"] == "FAIL"
    r = F.mutant_check(p, lambda k: F.judge_generated(k, _PE, 0x14819b1a0, 200, seed=0, stop_on_fail=True))
    assert r["n"] >= 4 and r["killed"] == r["n"], r


def test_weak_when_few_distinct_outputs():
    k = load_kernel(K / "k_14819b1a0.py")
    k.MIN_DISTINCT = 10 ** 6
    assert F.judge_generated(k, _PE, 0x14819b1a0, 50)["verdict"] == "WEAK"


def test_ejudge_false_fails_pass_with_reason():
    """Acceptance 3: 0x148233340 and 0x148235f70 (ejudge FAIL: "wrote no curve") pass. The real difference: on those
    ejudge trials the real call never returned (it jumped into random scope memory and hit the instruction limit,
    which ejudge read as "no write"). Such cases are invalid here, counted with their reason, not judged."""
    for addr, nw in ((0x148233340, False), (0x148235f70, True)):
        e = F.judge_generated(load_kernel(K / f"k_{addr:x}.py"), _PE, addr, 600, seed=1)
        assert e["verdict"] == "PASS" and e["pass"] == e["n"] >= 20, F.line(e)
        assert e["invalid"] and set(e["invalid_why"]) <= {"no_return", "bad_pointer", "ran_data"}
    assert "no_return" in F.judge_generated(load_kernel(K / "k_148233340.py"), _PE, 0x148233340, 600,
                                            seed=1)["invalid_why"]


def test_no_write_outcome():
    """The stability stepper leaves its level output unwritten on some paths; the kernel says so with None.
    A kernel that claims a write there fails."""
    k = load_kernel(K / "k_147ffa3d0.py")
    seen = [F.truth(*F.generated(k, _PE, 3, i), 0x147ffa3d0, k.OUT, 2_000_000)[0] for i in range(150)]
    assert None in seen and any(v is not None for v in seen)
    e = F.judge_generated(k, _PE, 0x147ffa3d0, 300, seed=3)
    assert e["pass"] == e["n"] == 300, F.line(e)
    m = _mutant(K / "k_147ffa3d0.py", "    level = None\n", "    level = 0\n")
    assert F.judge_generated(m, _PE, 0x147ffa3d0, 300, seed=3)["verdict"] == "FAIL"


def test_ports_of_agent_checks():
    """Acceptance 2 (short form; the full runs are in docs/rk.md): allowed maintenance and the stability stepper."""
    e = F.judge_generated(load_kernel(K / "k_147ee7390.py"), _PE, 0x147ee7390, 208, seed=1)
    assert (e["verdict"], e["pass"]) == ("PASS", 208), F.line(e)
    m = _mutant(K / "k_147ee7390.py", "    v = x - (stab_cost + exp0)", "    v = x - (stab_cost - exp0)")
    assert F.judge_generated(m, _PE, 0x147ee7390, 208, seed=1)["verdict"] == "FAIL"


def test_same_kernel_on_snapshot_rows():
    """A generated case saved as a capture-format row (Frozen pages) judges the same with the kernel unchanged."""
    p = K / "k_14819b1a0.py"
    k = load_kernel(p)
    rows = [F.case_row(k, _PE, 0x14819b1a0, 5, i) for i in range(20)]
    e = F.judge_rows(k, _PE, 0x14819b1a0, rows)
    assert (e["verdict"], e["pass"], e["n"]) in (("PASS", 20, 20), ("WEAK", 20, 20)), F.line(e)
    m = _mutant(p, "pow_fx(a.args[1], a.args[2])", "pow_fx(a.args[1] + 1, a.args[2])")
    assert F.judge_rows(m, _PE, 0x14819b1a0, rows)["verdict"] == "FAIL"


def test_emu_code_cache_flush():
    """A stub rewritten at a reused heap address runs its new bytes (unicorn caches translated blocks)."""
    x = emu_for("eu5-1.4.9")
    p = x.alloc(16)
    x.write(p, b"\xb8\x01\x00\x00\x00\xc3")
    assert x.call(p) == 1
    x.reset_heap()
    q = x.alloc(16)
    x.write(q, b"\xb8\x02\x00\x00\x00\xc3")
    assert q == p and x.call(q) == 2


def test_emu_scratch_teb_chkstk():
    """__chkstk (0x14b186db0) reads gs:[0x10]; with the scratch TEB the median 0x142f8ace0 runs without a stub."""
    x = emu_for("eu5-1.4.9")
    x.write(x.g(0x14fb5dd24), struct.pack("<i", 12))
    xs = [5, -3, 9, 1, 7]
    buf = x.alloc(40, xs)
    arr = x.alloc(16, (buf,))
    x.write(arr + 8, struct.pack("<ii", 5, 5))
    out = x.alloc(8)
    x.call(0x142f8ace0, out, arr)
    assert x.q(out) == 5


def test_emu_no_return_raises():
    x = emu_for("eu5-1.4.9")
    p = x.alloc(16)
    x.write(p, b"\xeb\xfe")          # jmp $
    try:
        x.call(p, limit=10_000)
    except NoReturn as ex:
        assert "did not return" in str(ex) and "heap data" in str(ex)
    else:
        raise AssertionError("no NoReturn")
