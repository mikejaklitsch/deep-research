"""Cross-build function matcher (x64 .pdata builds): what the old re/cmp145.py did, plus string anchors.

    match(pe_a, 0x145671100, pe_b, top=5)   # -> [(va_b, score, reason)], best first
    rk match 0x145671100 --from eu5-1.4.0 --to eu5-1.4.9 [--top N]

Candidates in B: functions whose size is within max(16, size // 50) of A's (cmp145's filter), the CAND_NEAR nearest
to A's position mapped linearly into B's .text, plus every B function that references one of the strings A
references (string anchors). Score per candidate:
- anchor: Jaccard of the string sets (A's strings vs the candidate's), weight 0.6 when A has strings
- mnemonic: cmp145's positional equality, averaged with a bag-of-mnemonics ratio (survives inserted code)
- operand: positional equality of operands with RIP-relative, call, jump and image-address operands masked
A function is its primary .pdata entry only (chained chunks are not merged), as in cmp145.
Per-build index (primary function starts and sizes, every C string in data sections) is cached in
work/<target>/match_index.pkl, keyed by the exe md5.
"""
import difflib
import pickle
import re
import time
from collections import Counter

import numpy as np

from . import disasm as D
from . import scan as S

CAND_NEAR = 1500                     # size-filtered candidates kept, nearest to A's mapped position
MAX_ANCHOR_REFS = 400                # strings referenced from more sites than this are too common to anchor
STR_RE = re.compile(rb"(?<=\0)[\x20-\x7e]{4,200}\0")
WIDE_HEX = re.compile(r"0x[0-9a-f]{7,}")


# ---- per-build index -----------------------------------------------------------------------------------------------
def _primaries(pe):
    """(starts VA, sizes) of .pdata entries that are not chained chunks."""
    p = pe.pdata
    keep = np.ones(len(p), dtype=bool)
    for k, u in enumerate(p[:, 2]):
        o = pe.va2off(pe.base + (int(u) & ~1))
        if o is not None and (pe.data[o] >> 3) & 4:
            keep[k] = False
    q = p[keep]
    return (q[:, 0].astype(np.int64) + pe.base), (q[:, 1] - q[:, 0]).astype(np.int64)


def _strings(pe):
    """{string: [VA]} for every NUL-preceded printable C string in non-code sections."""
    out = {}
    for s in pe.sections:
        if s.executable:
            continue
        mv = pe.data[s.raw_off:s.raw_off + s.raw_size]
        for m in STR_RE.finditer(mv):
            out.setdefault(m.group()[:-1].decode("latin1"), []).append(pe.base + s.rva + m.start())
    return out


_MEM = {}


def index(pe, work_dir=None):
    """{'starts', 'sizes', 'strings'} for a build; cached in memory and, with work_dir, on disk."""
    if pe.md5 in _MEM:
        return _MEM[pe.md5]
    f = work_dir / "match_index.pkl" if work_dir else None
    ix = None
    if f and f.exists():
        ix = pickle.load(open(f, "rb"))
        if ix.get("md5") != pe.md5:
            ix = None
    if ix is None:
        st, sz = _primaries(pe)
        ix = {"md5": pe.md5, "starts": st, "sizes": sz, "strings": _strings(pe)}
        if f:
            pickle.dump(ix, open(f, "wb"), protocol=pickle.HIGHEST_PROTOCOL)
    _MEM[pe.md5] = ix
    return ix


# ---- features ------------------------------------------------------------------------------------------------------
def _size_of(pe, ix, va):
    i = int(np.searchsorted(ix["starts"], va))
    if i < len(ix["starts"]) and ix["starts"][i] == va:
        return int(ix["sizes"][i])
    raise ValueError(f"0x{va:x} is not a function entry (primary .pdata start)")


def _insns(pe, va, size):
    return D._raw(pe, va, size)


def _op(i):
    s = i.op_str
    if i.mnemonic.startswith("j") or i.mnemonic == "call" or "rip" in s or WIDE_HEX.fullmatch(s):
        return "*"
    return s


def _strings_of(pe, ins):
    """Strings referenced RIP-relative from these instructions."""
    out = set()
    for i in ins:
        m = D.RIP_RE.search(i.op_str)
        if m:
            d = int(m.group(2), 16)
            s = pe.text_at(i.address + i.size + (d if m.group(1) == "+" else -d), min_len=4, n=201)
            if s and len(s) <= 200:
                out.add(s)
    return out


def _positional(a, b):
    return sum(x == y for x, y in zip(a, b)) / max(len(a), len(b), 1)


def _bag(a, b):
    ca, cb = Counter(a), Counter(b)
    return 2 * sum((ca & cb).values()) / max(len(a) + len(b), 1)


# ---- match ---------------------------------------------------------------------------------------------------------
def anchors(pe_b, ix_b, strings):
    """{function VA in B: set of strings it references} for the given strings (one rel32 pass over B's code)."""
    where = {}
    for s in strings:
        for va in ix_b["strings"].get(s, ()):
            where[va] = s
    if not where:
        return {}
    by_site = S.rel32(pe_b, list(where), S.RIP_EXTRAS)
    per = Counter(where[t] for _, t, _ in by_site)
    out = {}
    st = ix_b["starts"]
    for site, t, _ in by_site:
        s = where[t]
        if per[s] > MAX_ANCHOR_REFS:
            continue
        f = pe_b.func_of(site)
        if f is None:
            continue
        out.setdefault(f, set()).add(s)
    # keep only primary entries that the index knows
    return {f: v for f, v in out.items() if (i := int(np.searchsorted(st, f))) < len(st) and st[i] == f}


def match(pe_a, va_a, pe_b, top=5, work_a=None, work_b=None):
    """Best matches in B for the function at va_a in A -> [(va_b, score, reason)], best first."""
    ix_a, ix_b = index(pe_a, work_a), index(pe_b, work_b)
    size = _size_of(pe_a, ix_a, va_a)
    ins_a = _insns(pe_a, va_a, size)
    mn_a = [i.mnemonic for i in ins_a]
    op_a = [_op(i) for i in ins_a]
    str_a = _strings_of(pe_a, ins_a)

    st, sz = ix_b["starts"], ix_b["sizes"]
    tol = max(16, size // 50)
    ok = np.nonzero(np.abs(sz - size) <= tol)[0]
    ta, tb = pe_a.text(), pe_b.text()
    mapped = pe_b.base + tb.rva + (va_a - pe_a.base - ta.rva) * tb.vsize / ta.vsize
    ok = ok[np.argsort(np.abs(st[ok] - mapped), kind="stable")[:CAND_NEAR]]
    cands = {int(st[k]): int(sz[k]) for k in ok}
    anc = anchors(pe_b, ix_b, str_a)
    for f in anc:
        cands.setdefault(f, _size_of(pe_b, ix_b, f))

    rows = []
    for vb, sb in cands.items():
        ins_b = _insns(pe_b, vb, sb)
        mn_b = [i.mnemonic for i in ins_b]
        mn = (_positional(mn_a, mn_b) + _bag(mn_a, mn_b)) / 2
        rows.append([vb, sb, ins_b, mn])
    rows.sort(key=lambda r: -(r[3] + (len(anc.get(r[0], ())) / max(len(str_a), 1))))
    out = []
    for vb, sb, ins_b, mn in rows[:max(top * 4, 20)]:
        ob = [_op(i) for i in ins_b]
        op = _positional(op_a, ob)
        if op < 0.5:                                        # inserted code shifts positions: align instead
            op = max(op, difflib.SequenceMatcher(None, op_a, ob, autojunk=False).ratio()) if len(op_a) < 3000 \
                else op
        sb_set = anc.get(vb, set())
        if str_a:
            aj = len(str_a & sb_set) / len(str_a | (sb_set | _strings_of(pe_b, ins_b)))
            score = 0.6 * aj + 0.2 * mn + 0.2 * op
        else:
            aj = None
            score = 0.5 * mn + 0.5 * op
        why = f"size {sb} ({sb - size:+d}) mnem {mn:.3f} ops {op:.3f}"
        if aj is not None:
            why += f" strings {len(str_a & sb_set)}/{len(str_a)} jaccard {aj:.3f}"
        out.append((vb, round(score, 4), why))
    out.sort(key=lambda r: -r[1])
    return out[:top]


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from . import target as T
    from .cli import hexaddr, fmt
    from .pe import for_target

    def run(a):
        ta, tb = T.load(a.src), T.load(a.dst)
        t0 = time.time()
        res = match(for_target(ta), hexaddr(a.addr), for_target(tb), a.top, ta.work_dir(), tb.work_dir())
        for vb, sc, why in res:
            print(f"{fmt(vb)} {sc:.4f} {why}")
        print(f"# {time.time() - t0:.1f}s", flush=True)

    p = sub.add_parser("match", help="cross-build function matcher")
    p.add_argument("addr")
    p.add_argument("--from", dest="src", required=True)
    p.add_argument("--to", dest="dst", required=True)
    p.add_argument("--top", type=int, default=5)
    p.set_defaults(func=run)
