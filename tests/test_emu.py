"""T9a: rekit.emu on saved snapshot cases (Frozen) and on exe images (Image). Nothing attaches to a running game.

Ports of the old ~/tools/eu5re/win/ checks (t_one, t_diff, snap_handler replay, t_p3, t_avx, ver) to Frozen and
Image data. t_r14 compared captured stack bytes with the live game's memory, so it has no frozen form.
"""
from local_data import need
import json
import random
import sys
from pathlib import Path

from rekit import target as T
from rekit.emu import Emulator, Frozen, for_target as emu_for
from rekit.pe import for_target

ROOT = Path(__file__).resolve().parent.parent
G = Path(__file__).parent / "golden/t9"
BUILDER = 0x141b82b60     # converter builder: r8 holds the CURVE (p0..p4, kind byte at +0x80)


def _eu5():
    return for_target(T.load("eu5-1.4.9"))


def _cases():
    return ROOT / "work/eu5-1.4.9/captures/cases"


def _rows(name=None):
    for f in sorted(_cases().glob(f"{name or '*'}.jsonl")):
        for line in open(f, encoding="utf-8"):
            yield from json.loads(line)["rows"]


def _frozen(pe, r):
    return Emulator(Frozen.from_case(pe, r), overlays={int(r["rsp"], 0): bytes.fromhex(r["stk"])}, tid=r["tid"])


def _truth(x, r):
    """The real lambda's CURVE at the builder (kind, p) and the curve it built at rbp+0x108 (old replay.run_truth)."""
    if r.get("mode") == "vcall":
        out = int(r["rdx"], 0)
        x.call(int(r["fn"], 0), *(int(r[k], 0) for k in ("rcx", "rdx", "r8", "r9")))
        return "v", [x.q(out)], None
    rbp = int(r["rbp"], 0)

    def at_builder(c):
        cv = c.reg("r8")
        return c.b(cv + 0x80), [c.q(cv + 8 * i) for i in range(5)]
    x.call(0x140000000 + int(r["fn"], 16), int(r["obj"], 0), rbp + 0x100, rbp + 0x2c0, rbp,
           stack=[int(r["r14"], 0), int(r["r12"], 0)], stop={BUILDER: at_builder}, peek=True)
    assert x.stopped, "returned without calling the converter builder"
    kind, p = x.stopped[1]
    return kind, p, [x.q(rbp + 0x108 + 8 * i) for i in range(5)]


def test_versions():
    """ver.py: the venv's unicorn is the one the snapshots were taken with."""
    import unicorn
    assert unicorn.__version__ == "2.1.4", unicorn.__version__


def test_frozen_replay_all_cases():
    """t_one, t_diff and the snap_handler run: every snapshot row, replayed on its saved pages only, gives the
    kind, p and built curve (or vcall value) the handler recorded when the game was frozen."""
    pe, n, bad, avx = _eu5(), 0, [], 0
    for r in _rows():
        x = _frozen(pe, r)
        kind, p, built = _truth(x, r)
        n += 1
        avx += x.avx_steps
        if r.get("mode") == "vcall":
            ok = str(p[0]) == r["value"]
        else:
            ok = kind == r["kind_in"] and [str(v) for v in p] == r["p_in"] and [str(v) for v in built] == r["p_built"]
        if not ok:
            bad.append((r["fn"], r["seq"]))
        assert not x.missing, (r["fn"], [hex(m) for m in x.missing[:3]])
    assert n == 727 and not bad, (n, bad[:5])
    assert avx > 0      # the AVX shim ran inside real lambdas and the results still match


def test_frozen_p3_gap():
    """t_p3: for lambda 148227680, the object's max (FUN_143108480) minus its current value at +0xd10, in 1e5 units,
    is the captured p3 in 2^30 fixed point (p3 = gap * 2^30 / 100000, rounded; 0 when the gap is negative)."""
    pe, n = _eu5(), 0
    for r in _rows("148227680"):
        x = _frozen(pe, r)
        d = x.d(int(r["rbp"], 0) + 8)
        obj = x.q(x.q(x.q(x.g(0x14fb1f2b0)) + 0x150) + 8 * d)
        buf = x.alloc(0x200)
        x.call(0x143108480, obj, buf, 0)
        gap = x.q(buf) - x.q(obj + 8 * 0x1a2)
        assert max(0, (gap * (1 << 30) + 50000) // 100000) == int(r["p"][3]), (d, gap, r["p"][3])
        n += 1
    assert n == 6


def test_avx_image():
    """t_avx: FUN_14821fb70 on zeroed buffers reaches VEX moves; the shim runs them and the call returns."""
    x = emu_for("eu5-1.4.9")
    x.call(0x14821fb70, x.alloc(0x100), x.alloc(0x400), x.alloc(8), x.alloc(0x400), stack=[0, 0], limit=200)
    assert x.avx_steps > 0


def test_curve_matches_old_emu():
    """FUN_147e97210 (curve evaluator, kinds 0 to 5) equals old emu.py on 1,000 seeded inputs, errors included."""
    need(G / "capture.py")
    sys.path.insert(0, str(G))
    import capture
    x = emu_for("eu5-1.4.9")
    gold = [json.loads(line) for line in open(G / "curve_147e97210.jsonl")]
    ins = capture.inputs()
    assert len(gold) == len(ins) == 1000
    bad = []
    for (kind, p, v), g in zip(ins, gold):
        assert (kind, p, v) == (g["kind"], g["p"], g["x"])
        x.reset_heap()
        c = x.alloc(0x100, qwords=p)
        x.write(c + 0x80, bytes([kind]))
        out = x.alloc(8)
        try:
            x.call(0x147e97210, c, out, v)
            got = x.q(out)
        except RuntimeError:
            got = "error"
        if got != g["out"]:
            bad.append((kind, p, v, got, g["out"]))
    assert not bad, bad[:3]


def _hash_45c1a0(words):
    h, s = 0xf73a51c9, 0
    for w in reversed(words):
        h ^= (w << s) & 0xffffffff
        s = (s + 8) & 31
    return h


def test_x86_ntw_string_hash():
    """x86 stdcall on Napoleon.exe (Image): FUN_0045c1a0, the 16-bit word hash of a string object
    {u16 length at +0, data pointer at +8}, against its Python reference on 200 seeded strings."""
    x = emu_for("ntw-1.3.0")
    assert x.bits == 32
    R = random.Random(3)
    for _ in range(200):
        words = [R.randrange(0x10000) for _ in range(R.randrange(0, 40))]
        x.reset_heap()
        data = x.alloc(2 * len(words) + 2)
        x.write(data, b"".join(w.to_bytes(2, "little") for w in words))
        obj = x.alloc(0x20)
        x.write(obj, len(words).to_bytes(2, "little"))
        x.setd(obj + 8, data)
        assert x.call(0x45c1a0, obj, conv="stdcall") & 0xffffffff == _hash_45c1a0(words), words
