"""T2a: rekit.scan against golden output of the old scripts (tests/golden/t2/README.md lists the commands).

Where an old script was wrong, the test proves it instead of copying it:
- misaligned: the old line's address is not an instruction start in a linear decode from its function's entry
  (old bytescan decoded at every opcode byte; old offscan tried start points 2 to 7 bytes back). rekit keeps only
  instructions on the decode boundary.
- substring: old offscan matched '0x3a4' inside a longer number (for example [ebp + 0x3a48e]).
- truncated: old strrefs stopped at 15 references, old callers printed 12.
- caller context: old callers_ctx accepted any clean decode run up to 40 bytes back, so several contexts start inside
  other instructions; rekit's context (disasm.before) is checked against a decode from the function entry.
"""
import ast
import re
import time
from pathlib import Path

from rekit import disasm as D
from rekit import scan as S
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t2"


def ntw():
    return for_target(T.load("ntw-1.3.0"))


def eu5():
    return for_target(T.load("eu5-1.4.9"))


def _lines(name):
    return [s.rstrip("\n") for s in open(G / name) if s.strip()]


def _starts_from_entry(pe, va):
    """Instruction starts in a linear decode from va's function entry up to va (None when no entry is known)."""
    f = pe.func_of(va)
    if f is None:
        return None
    return {l.address for l in D.span(pe, f, va + 16)}


def _misaligned(pe, va):
    starts = _starts_from_entry(pe, va)
    return starts is not None and va not in starts


# ---- references ----------------------------------------------------------------------------------------------------
def test_eu5_xref():
    pe = eu5()
    rows = [re.match(r"(.*?)\s+site 0x([0-9a-f]+) \(\+(\d)\)", s).groups() for s in _lines("eu5_xref.txt")]
    want = {}
    for label, site, extra in rows:
        want.setdefault(label.strip(), set()).add((int(site, 16), f"rip+{extra}"))
    for label, w in want.items():
        if label.startswith("0x"):
            got = {(r.site, r.kind) for r in S.refs(pe, [int(label, 16)])}
        else:
            got = {(r.site, r.kind) for _, rs in S.string_refs(pe, ast.literal_eval(label)) for r in rs}
        assert w <= got, f"{label}: missing {sorted(w - got)[:3]}"
        # New hits come only from the imm16 form (rip+6) the old scan did not try; each is a real instruction whose
        # RIP operand is the target.
        for site, kind in got - w:
            assert kind == "rip+6", (label, hex(site), kind)


def test_eu5_refs_batched_equals_single():
    """One refs() sweep for several addresses gives, per address, the same Refs as one sweep per address."""
    pe = eu5()
    targets = [0x14fc20300, 0x14fb7f420, 0x147edc0b0]
    batched = {}
    for r in S.refs(pe, targets):
        batched.setdefault(r.target, []).append(r)
    for t in targets:
        assert batched.get(t, []) == S.refs(pe, [t]), hex(t)


def test_ntw_strrefs():
    pe = ntw()
    for s in _lines("ntw_strrefs.txt"):
        name, va, refs = re.match(r"('.*?') @ (0x[0-9a-f]+) refs: (\[.*\])", s).groups()
        got = dict(S.string_refs(pe, ast.literal_eval(name)))
        sites = [r.site for r in got[int(va, 16)]]
        old = [int(x, 16) for x in ast.literal_eval(refs)]
        assert sites[:15] == old, name            # truncated at 15 by the old script
        assert len(old) == 15 or sites == old, name


def test_ntw_callers():
    pe = ntw()
    for s in _lines("ntw_callers.txt"):
        t, hits, ptrs = re.match(r"(0x[0-9a-f]+) (\[.*?\]) ptrs (\[.*\])", s).groups()
        got = [f"{r.kind} {hex(r.site)}" for r in S.callers(pe, [int(t, 16)])]
        assert got[:12] == ast.literal_eval(hits), t
        assert [hex(v) for v in pe.ptrs_to(int(t, 16), limit=10)] == ast.literal_eval(ptrs), t


def test_ntw_callers_ctx():
    pe = ntw()
    cur, want = None, {}
    for s in _lines("ntw_callers_ctx.txt"):
        if s.startswith("== callers of "):
            cur = int(s.split()[-1], 16)
            want[cur] = {}
        else:
            site, ctx = re.match(r"\s+([0-9a-f]+)  (.*)", s).groups()
            want[cur][int(site, 16)] = ctx
    for t, w in want.items():
        got = [r.site for r in S.callers(pe, [t], jumps=False)]
        assert got == sorted(w), hex(t)
        for site, old in w.items():
            ctx = S.caller_context(pe, site, 3)
            assert len(ctx) == 3 and ctx[-1].address + ctx[-1].size == site, hex(site)
            new = "; ".join(f"{l.mnemonic} {l.op_str}" for l in ctx)
            if new != old:
                # Proof: a decode from the function entry passes through rekit's context, so it is the real one.
                starts = _starts_from_entry(pe, site)
                assert starts is not None and all(l.address in starts for l in ctx), (hex(site), new, old)


def test_ntw_ptrrefs():
    pe = ntw()
    want = []
    for s in _lines("ntw_ptrrefs.txt"):
        t, va, run, slot = re.match(r"([0-9a-f]+) at ([0-9a-f]+)  run start ([0-9a-f]+) slot \+0x([0-9a-f]+)", s).groups()
        want.append((int(t, 16), int(va, 16), int(run, 16)))
    got = [(t, va, run) for t in dict.fromkeys(w[0] for w in want) for va, run in S.pointer_refs(pe, t)]
    assert got == want


# ---- operand and offset scans --------------------------------------------------------------------------------------
def _parse_ins(s):
    a, rest = s.split(None, 1)
    mn, _, ops = rest.strip().partition(" ")
    return int(a, 16), mn, re.sub(r"\s+", " ", ops.strip())


def _as_set(lines):
    return {(l.address, l.mnemonic, l.op_str) for l in lines}


def test_ntw_opsearch():
    """The golden is a full linear sweep of .text; the prefilter plus local decode must find exactly the same."""
    pe = ntw()
    want = {_parse_ins(s) for s in _lines("ntw_opsearch_280cc.txt")}
    assert _as_set(S.operand_search(pe, value=0x280cc)) == want


def _check_superset(pe, want, got, allow_old):
    """Every old line is found, unless allow_old proves it wrong; returns the old lines that were proven wrong."""
    gotset = _as_set(got)
    wrong = []
    for w in want:
        if w not in gotset:
            assert allow_old(w), f"0x{w[0]:x} {w[1]} {w[2]} missing"
            wrong.append(w)
    return wrong


def test_ntw_bytescan():
    pe = ntw()
    want = {_parse_ins(s) for s in _lines("ntw_bytescan.txt")}
    rx = r"^and (byte|dword) ptr \[e.. \+ 0x3[0-9a-f]\], 0x"
    got = S.operand_search(pe, regex=rx, opcodes=[0x80, 0x83])
    wrong = _check_superset(pe, want, got, lambda w: _misaligned(pe, w[0]))
    assert len(wrong) == 8, len(wrong)                # the 8 'and byte ptr' lines all start inside other instructions
    assert _as_set(got) <= want


def _offscan(name, writes_only):
    pe = ntw()
    want = {_parse_ins(s) for s in _lines(name)}
    got = S.offset_scan(pe, 0x3a4, writes_only=writes_only)
    exact = re.compile(r"\+ 0x3a4\]")
    _check_superset(pe, want, got, lambda w: not exact.search(w[2]) or _misaligned(pe, w[0]))
    for l in got:
        if (l.address, l.mnemonic, l.op_str) not in want:
            # New: writers the old mnemonic list missed (fstp, xor, ...), or a hit at a start point old offscan
            # did not try; each is on the decode boundary from its function entry.
            assert exact.search(l.op_str) and not _misaligned(pe, l.address), (hex(l.address), l.mnemonic, l.op_str)
    return got


def test_ntw_offscan_write():
    _offscan("ntw_offscan_3a4.txt", True)


def test_ntw_offscan_any():
    _offscan("ntw_offscan_3a4_any.txt", False)


# ---- x64 and timing ------------------------------------------------------------------------------------------------
def test_eu5_scans_timed():
    """Each scan under 15 s on eu5.exe, and the x64 paths agree with an independent decode."""
    pe = eu5()
    t0 = time.time()
    rs = S.refs(pe, [0x14fc20300])
    t1 = time.time()
    cs = S.callers(pe, [0x147ec6750])
    t2 = time.time()
    ps = S.pointer_refs(pe, pe.base + 0x1000)
    t3 = time.time()
    off = S.offset_scan(pe, 0x1196c, writes_only=False)
    t4 = time.time()
    ops = S.operand_search(pe, value=0x1196c)
    t5 = time.time()
    gr = S.operand_search(pe, regex=r"^movabs ", opcodes=[0xB8])
    t6 = time.time()
    times = {"refs": t1 - t0, "callers": t2 - t1, "ptrs": t3 - t2, "offset": t4 - t3, "ops": t5 - t4, "grep": t6 - t5}
    print("    eu5 timings " + " ".join(f"{k} {v:.1f}s" for k, v in times.items()))
    assert all(v < 15 for v in times.values()), times
    assert len(rs) >= 81 and cs, (len(rs), len(cs))
    for r in rs[:20]:
        l = D.decode_at(pe, S.containing(pe, r.site)[0])
        assert l.target == 0x14fc20300, (hex(r.site), l.op_str)
    for r in cs:
        l = D.decode_at(pe, r.site)
        assert l.mnemonic in ("call", "jmp") and int(l.op_str, 16) == 0x147ec6750, hex(r.site)
    assert all("0x1196c]" in l.op_str for l in off) and {l.address for l in off} <= {l.address for l in ops}
    assert all(l.mnemonic == "movabs" for l in gr)
