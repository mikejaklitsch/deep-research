"""T8b build: rekit.typed_build against the last typed_build.sh run (the bridge's re/fields and ~/ghidra_ntw/out_typed,
frozen in work/ntw-1.3.0/fixtures/t8b). See tests/golden/t8b_build/README.md."""
import hashlib
import os
import tempfile
from pathlib import Path

from rekit import ghidra
from rekit import target as T
from rekit.typed_build import build

G = Path(__file__).parent / "golden" / "t8b_build"
FX = T.ROOT / "work/ntw-1.3.0/fixtures/t8b"


def _decomp(tmp):
    """The untyped decompiles the last build saw: fixture out/ files named in decomp_list.txt, as symlinks."""
    d = Path(tmp) / "decomp"
    d.mkdir()
    for name in G.joinpath("decomp_list.txt").read_text(encoding="utf-8").split():
        os.symlink(FX / "out" / name, d / name)
    return d


def _md5s():
    return {a: m for m, a in (l.split() for l in G.joinpath("out_typed_50.md5").read_text(encoding="utf-8").splitlines())}


def test_build_inputs():
    """fields.tsv, sigs_vtable.tsv and sigs.tsv equal the files the last old build left in re/fields (no Ghidra)."""
    if not FX.is_dir():
        return
    seen = {}
    real = ghidra.decompile_typed
    ghidra.decompile_typed = lambda t, addrs, f, s, out=None: seen.setdefault("addrs", addrs) and []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            build(T.load("ntw-1.3.0"), out, fields=FX / "fields_in", decomp=_decomp(tmp))
            for name in ("fields.tsv", "conflicts.txt", "verified.txt", "sigs_vtable.tsv", "sigs.tsv"):
                assert (out / name).read_bytes() == (FX / "fields_in" / name).read_bytes(), f"{name} differs"
    finally:
        ghidra.decompile_typed = real
    assert len(seen["addrs"]) == 4697, len(seen["addrs"])   # 4824 names in the old list, 127 of them zero-padded twins
    assert {int(a, 16) for a in _md5s()} <= set(seen["addrs"])


def test_build_typed50():
    """One Ghidra session (about 4 min, nearly all of it applying sigs): the 50 functions decompile byte-identical
    to the old out_typed. A zero-padded old name (f_00407740.c) is written unpadded (f_407740.c)."""
    if not FX.is_dir():
        return
    want = _md5s()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        build(T.load("ntw-1.3.0"), out, fields=FX / "fields_in", decomp=_decomp(tmp), only={int(a, 16) for a in want})
        bad = [a for a, m in want.items()
               if hashlib.md5((out / "out_typed" / f"f_{int(a, 16):x}.c").read_bytes()).hexdigest() != m]
    assert not bad, f"{len(bad)}/50 typed decompiles differ from out_typed: {bad}"
