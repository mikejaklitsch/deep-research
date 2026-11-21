"""NTW call recordings (ntw-ai-bridge dll/hooks_rec.c): decode a recording into replay cases, write recorder specs.
Ported from ntw-ai-bridge tools/rec_read.py and tools/rec_spec.py (T10b-1).

read(spec, bin, out_dir): one <fn>.jsonl per function, each line one call:
 {"fn","id","parent","tid","ret_addr","ecx","args":[..],"in":{path: u32|null}, "eax","edx","st0": float|null,
 "fpu_prec": x87 precision at exit (f32 = D3D single-precision mode), "out":{path: u32|null},
 "callees":[{"fn","id","ecx","args","eax","edx","st0"}], "blocks": [block starts this call ran, from the spec's B
 lines], "complete": exit seen, "esp": entry stack pointer, "image_base": runtime exe base, "mem_in"/"mem_out":
 {hex address: u32} entry and exit memory the spec covers, "mem_types": {hex address: type} for exit addresses,
 callees[k]["mem_post"]: memory after that call returned (R lines)}. u32 values are plain ints; floats passed as args
 are u32 bit patterns (decode by type). Callees are direct children: recorded F functions and anything called from a
 C line call site (args = the first six stack dwords; "ext:addr" = outside the exe), in call order.
M line ranges (v7) go to a side file, <fn>.regions, one line per case that has any: {"id", "mem": [[hex start,
hex bytes]] at entry, "post": {callee index: {hex address: u32}} the dwords a range shows changed after that callee}.

spec(t, addrs): F addr nargs cap; I path type for every memory read reached from this/params/globals through pointer
chains (writes give both I and O); R eax/path type for reads through a pointer a call returned; M ranges; B block
starts and C call sites (blocks=True); --callees adds an F line (no paths) for each direct callee. UNVERIFIED: regex
over Ghidra C, not a C parser.
"""
import collections
import json
import mmap
import os
import random
import re
import struct
import sys
from pathlib import Path

PER_PATH = 20   # cases kept per distinct path (UNVERIFIED choice: keeps ~10% of cases, every path)
PREF = 0x400000


# ---------------------------------------------------------------------------------------------------------------- read

def path_re(maxd):
    """What hooks_rec.c rec_parse_path accepts: up to REC_MAXD offsets (10 since 2026-11-05, 6 before)."""
    return re.compile(r"(ecx|eax|sp|a\d|g[0-9a-fA-F]+)(/[0-9a-fA-F]+){1,%d}$" % maxd)


def resolve(vals, bases, image_base, fallback=None):
    """{path: u32|None} -> ({address: u32}, {path: address}). Pointer prefixes come from vals, else from fallback
    (the entry values: exit and post-call paths share their pointer chains with the entry ones)."""
    mem, where = {}, {}
    for path, val in vals.items():
        parts = path.split("/")
        b = parts[0]
        v = bases.get(b) if not b.startswith("g") else int(b[1:], 16) - PREF + image_base
        for j, o in enumerate(parts[1:]):
            if v is None:
                break
            addr = (v + int(o, 16)) & 0xFFFFFFFF
            if j == len(parts) - 2:
                where[path] = addr
                if val is not None:
                    mem[addr] = val
            else:
                pre = "/".join(parts[:j + 2])
                v = vals.get(pre) if vals.get(pre) is not None else (fallback or {}).get(pre)
    return mem, where


def read_spec(path, maxd=10):
    pre = path_re(maxd)
    fns = []
    for line in open(path):
        p = line.split()
        if not p:
            continue
        if p[0] == "F":
            if len(fns) == 2048:
                break
            fns.append({"addr": p[1].lower().lstrip("0") or "0", "nargs": min(int(p[2]), 10), "in": [], "out": [],
                        "ret": [], "blocks": [], "types": {}})
        elif p[0] == "B" and fns and len(p) > 1:
            fns[-1]["blocks"].append(p[1].lower().lstrip("0"))
        elif p[0] in ("I", "O", "R") and fns and len(p) > 1 and pre.match(p[1]):
            lst = fns[-1][{"I": "in", "O": "out", "R": "ret"}[p[0]]]
            if len(lst) < 256:   # hooks_rec.c REC_MAXP
                lst.append(p[1])
            if len(p) > 2:
                fns[-1]["types"][p[1]] = p[2]
    return fns


def st0_value(fsw, ftw, raw):
    top = (fsw >> 11) & 7
    if (ftw >> (2 * top)) & 3 == 3 and ftw != 0:   # tag says empty (full tag word); 0 = all valid
        return None
    mant, se = struct.unpack("<QH", raw)
    sign, exp = se >> 15, se & 0x7FFF
    if exp == 0 and mant == 0:
        return -0.0 if sign else 0.0
    if exp == 0x7FFF:
        return float("nan") if mant << 1 else (float("-inf") if sign else float("inf"))
    v = mant * 2.0 ** (exp - 16383 - 63)
    return -v if sign else v


def okw(n):
    """Words in an ok mask for n paths (hooks_rec.c REC_OKW)."""
    return (n + 31) // 32 if n > 32 else 1


def bw(n):
    """Words in a block mask for n B lines (hooks_rec.c REC_BW)."""
    return (n + 31) // 32 if n > 64 else 2


def bits(words):
    m = 0
    for k, w in enumerate(words):
        m |= w << (32 * k)
    return m


def ranges(b, j):
    """v7 M ranges at j -> ([(start, bytes)], byte length)"""
    nm, k, out = struct.unpack_from("<I", b, j)[0], j + 4, []
    for _ in range(nm):
        start, n = struct.unpack_from("<2I", b, k)
        out.append((start, b[k + 8:k + 8 + n]))
        k += 8 + n
    return out, k - j


def dwords(rngs):
    """[(start, bytes)] -> {address: u32}"""
    m = {}
    for start, raw in rngs:
        for k, v in enumerate(struct.unpack_from(f"<{len(raw) // 4}I", raw)):
            m[(start + 4 * k) & 0xFFFFFFFF] = v
    return m


def trail(b, j, v7=False):
    """R trailer at j -> ((nr, values + [ok bits], ranges), byte length)"""
    nr = struct.unpack_from("<I", b, j)[0]
    rv = struct.unpack_from(f"<{nr + okw(nr)}I", b, j + 4)
    n = 4 * (1 + nr + okw(nr))
    rg, nrg = ranges(b, j + n) if v7 else ([], 0)
    return (nr, list(rv[:nr]) + [bits(rv[nr:])], rg), n + nrg


def ranges_len(b, j):
    nm, k = struct.unpack_from("<I", b, j)[0], j + 4
    for _ in range(nm):
        k += 8 + struct.unpack_from("<I", b, k + 4)[0]
    return k - j


def trail_len(b, j, v7=False):
    nr = struct.unpack_from("<I", b, j)[0]
    n = 4 * (1 + nr + okw(nr))
    return n + (ranges_len(b, j + n) if v7 else 0)


def open_bin(binpath):
    """The recording, mapped instead of read: pages come in as the parse reaches them."""
    with open(binpath, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            raise ValueError("empty recording")
        return mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)


def _version(b):
    ver = int(b[6:7]) if b[:6] == b"NTWREC" else 0
    assert 1 <= ver <= 7 and b[7:8] == b"\n", "bad magic"
    return ver


def decode(spec, binpath):
    """Decode with the current path depth; recordings made by the 6-deep DLL misparse if their spec has deeper
    lines, so fall back to 6 when the parse fails. Two passes: pick() chooses the calls to keep, then only those are
    decoded in full (one pass held every call: a 6 GB recording took 28.7 GB of RAM)."""
    for d in (10, 6):
        try:
            return decode_d(spec, binpath, d, *pick(spec, binpath, d))
        except (ValueError, IndexError, struct.error):
            if d == 6:
                raise


def pick(spec, binpath, maxd, per_path=None):
    """Pass 1: the ids to decode. Keeps per_path recorded calls per (function, block mask, callee order, complete),
    a uniform random sample over the battle (seeded), plus each kept call's direct children (its callee list) and
    the callee records the decoder merges into them. Returns (ids to decode, ids that are cases)."""
    per_path = per_path or PER_PATH
    rng = random.Random(0)
    fns = read_spec(spec, maxd)
    b = open_bin(binpath)
    ver = _version(b)
    v7, v6, v5, v4, v2 = ver >= 7, ver >= 6, ver >= 5, ver >= 4, ver >= 2
    i = 16 if v5 else 8
    calle = {}    # open callee records: id -> (fn, parent)
    rec = {}      # open recorded calls: id -> [fi, kid-order hash, [kid ids], merged-from id or None]
    res = {}      # key -> [count, [(id, ids to keep)]]

    def add(key, cid, st):
        r = res.setdefault(key, [0, []])
        r[0] += 1
        ids = [cid] + st[2] + ([st[3]] if st[3] else [])
        if len(r[1]) < per_path:
            r[1].append(ids)
        else:
            j = rng.randrange(r[0])
            if j < per_path:
                r[1][j] = ids

    def kid(parent, cid, fn, hashed=True):
        st = rec.get(parent)
        if st:
            st[2].append(cid)
            if hashed:
                st[1] = (st[1] * 1000003 + hash(fn)) & 0xFFFFFFFFFFFF

    while i + 4 <= len(b):
        kind, flag, fi = struct.unpack_from("<BBH", b, i)
        if kind == 3:
            tid, cid, parent, callee = struct.unpack_from("<4I", b, i + 4)
            fn = f"{callee:x}" if flag else f"ext:{callee:x}"
            calle[cid] = (fn, parent)
            kid(parent, cid, fn)
            i += 56 + 4 * v5
            if v6:
                i += trail_len(b, i, v7)
        elif kind == 1:
            f = fns[fi]
            tid, cid, parent = struct.unpack_from("<3I", b, i + 4)
            n = 5 + v5 + f["nargs"] + len(f["in"]) + okw(len(f["in"]))
            i += 4 + 4 * n
            if v7:
                i += ranges_len(b, i)
            if v6:
                i += trail_len(b, i, v7)
            p = calle.get(parent)
            merged = parent if p and p[0] == f["addr"] else None   # the decoder's hook re-aim merge
            if merged:
                kid(p[1], cid, f["addr"], hashed=False)            # takes the callee record's place in its parent
            else:
                kid(parent, cid, f["addr"])
            rec[cid] = [fi, 0, [], merged]
        elif kind == 2:
            tid, cid = struct.unpack_from("<2I", b, i + 4)
            f = fns[fi] if fi != 0xFFFF else {"out": [], "blocks": []}
            no = len(f["out"])
            nbw = bw(min(len(f["blocks"]), 192)) if v2 else 0
            hw = no + okw(no) + nbw
            mask = bits(struct.unpack_from(f"<{nbw}I", b, i + 36 + 4 * (hw - nbw))) if nbw else 0
            if fi == 0xFFFF:
                calle.pop(cid, None)
            elif cid in rec:
                st = rec.pop(cid)
                add((st[0], mask & ((1 << min(len(f["blocks"]), 192)) - 1), st[1], True), cid, st)
            i += 36 + 4 * hw + (trail_len(b, i + 36 + 4 * hw, v7) if v4 else 0)
        else:
            raise ValueError(f"bad event kind {kind} at {i}")
    for cid, st in rec.items():     # never returned (battle ended inside it)
        add((st[0], None, st[1], False), cid, st)
    b.close()
    # cases: the sampled calls themselves. The rest of the ids are their callees and merged records; a recorded
    # function among those callees has no callees of its own kept, so it is not a case
    return {x for r in res.values() for ids in r[1] for x in ids}, {ids[0] for r in res.values() for ids in r[1]}


def decode_d(spec, binpath, maxd, keep=None, cases=None):
    fns = read_spec(spec, maxd)
    b = open_bin(binpath)
    ver = _version(b)
    v6, v7 = ver >= 6, ver >= 7   # v6: entries carry the parent's R reads from just before the call; v7: M ranges
    v2, v3, v4, v5 = ver >= 2, ver >= 3, ver >= 4, ver >= 5   # blocks, x87 control word, R reads, esp + image base
    image_base, i, calls = PREF, 8, {}
    if v5:
        image_base = struct.unpack_from("<I", b, 8)[0]
        i = 16
    while i + 4 <= len(b):
        kind, flag, fi = struct.unpack_from("<BBH", b, i)
        f = fns[fi] if fi != 0xFFFF else {"addr": None, "out": [], "blocks": []}
        if kind == 3:   # callee made from a recorded call site
            tid, cid, parent, callee, ret, ecx, edx = struct.unpack_from("<7I", b, i + 4)
            esp = struct.unpack_from("<I", b, i + 32)[0] if v5 else None
            if keep is not None and cid not in keep:
                i += 56 + 4 * v5
                if v6:
                    i += trail_len(b, i, v7)
                continue
            calls[cid] = {"fn": f"{callee:x}" if flag else f"ext:{callee:x}", "id": cid, "parent": parent, "tid": tid,
                          "ret_addr": f"{ret:x}", "ecx": ecx, "edx": edx, "esp": esp,
                          "args": list(struct.unpack_from("<6I", b, i + 32 + 4 * v5)), "callee_only": True,
                          "complete": False}
            i += 56 + 4 * v5
            if v6:
                calls[cid]["_pre"], n6 = trail(b, i, v7)
                i += n6
            continue
        if kind == 1:
            h = 5 + v5
            ni = len(f["in"])
            n = h + f["nargs"] + ni + okw(ni)
            if keep is not None and struct.unpack_from("<I", b, i + 8)[0] not in keep:
                i += 4 + 4 * n
                if v7:
                    i += ranges_len(b, i)
                if v6:
                    i += trail_len(b, i, v7)
                continue
            v = struct.unpack_from(f"<{n}I", b, i + 4)
            tid, cid, parent, ret, ecx = v[:5]
            esp = v[5] if v5 else None
            args = list(v[h:h + f["nargs"]])
            vals, ok = v[h + f["nargs"]:h + f["nargs"] + ni], bits(v[h + f["nargs"] + ni:])
            calls[cid] = {"fn": f["addr"], "id": cid, "parent": parent, "tid": tid, "ret_addr": f"{ret:x}", "ecx": ecx,
                          "esp": esp, "args": args,
                          "in": {p: (vals[k] if ok >> k & 1 else None) for k, p in enumerate(f["in"])},
                          "complete": False}
            i += 4 + 4 * n
            if v7:
                calls[cid]["_rng"], n7 = ranges(b, i)
                i += n7
            if v6:
                calls[cid]["_pre"], n6 = trail(b, i, v7)
                i += n6
        elif kind == 2:
            tid, cid, eax, edx = struct.unpack_from("<4I", b, i + 4)
            if keep is not None and cid not in keep:
                no = len(f["out"])
                hw = no + okw(no) + (bw(min(len(f["blocks"]), 192)) if v2 else 0)
                i += 36 + 4 * hw + (trail_len(b, i + 36 + 4 * hw, v7) if v4 else 0)
                continue
            fsw, ftw = struct.unpack_from("<HH", b, i + 20)
            raw = bytes(b[i + 24:i + 34])
            fcw = struct.unpack_from("<H", b, i + 34)[0]
            no = len(f["out"])
            nbw = bw(min(len(f["blocks"]), 192)) if v2 else 0
            hw = no + okw(no) + nbw               # out values, ok words, block mask
            v = struct.unpack_from(f"<{hw}I", b, i + 36)
            mask = bits(v[hw - nbw:]) if v2 else 0
            if v2:
                v = v[:hw - nbw]
            v = list(v[:no]) + [bits(v[no:])]
            post, npost = None, 0
            if v4:
                post, npost = trail(b, i + 36 + 4 * hw, v7)
            c = calls.setdefault(cid, {"fn": f["addr"], "id": cid})
            if post:
                c["_post"] = post
            f = f if fi != 0xFFFF else {"out": [], "blocks": []}
            c["blocks"] = [a for k, a in enumerate(f["blocks"][:192]) if mask >> k & 1]
            c.update({"eax": eax, "edx": edx, "st0": st0_value(fsw, ftw, raw),
                      "fpu_prec": ("f32", "?", "f64", "x80")[fcw >> 8 & 3] if v3 else None,
                      "out": {p: (v[k] if v[-1] >> k & 1 else None) for k, p in enumerate(f["out"])},
                      "complete": True})
            i += 36 + 4 * hw + npost
        else:
            raise ValueError(f"bad event kind {kind} at {i}")
    # A call the DLL re-aims at a hook is recorded as a callee named by the game function; when the hook then calls
    # the real (recorded) function, that call is a child of the callee record. Merge the two: the real call takes the
    # callee's place (parent, return address, and the parent's post-call reads, which ride on the callee's exit).
    for c in list(calls.values()):
        p = calls.get(c.get("parent"))
        if p and p.get("callee_only") and p["fn"] == c["fn"] and not c.get("callee_only"):
            c["parent"], c["ret_addr"] = p["parent"], p["ret_addr"]
            for k in ("_post", "_pre"):
                if k in p:
                    c[k] = p[k]
            del calls[p["id"]]
    kids = collections.defaultdict(list)
    for c in calls.values():
        if c.get("parent"):
            kids[c["parent"]].append(c)
    byaddr = {f["addr"]: f for f in fns}
    for c in calls.values():
        f = byaddr.get(c["fn"])
        c["image_base"] = image_base
        if f and "in" in c:
            bases = {"ecx": c["ecx"], "sp": c.get("esp"), **{f"a{k}": a for k, a in enumerate(c["args"])}}
            m, _ = resolve(c["in"], bases, image_base)
            c["mem_in"] = {f"{a:x}": v for a, v in m.items()}
            if "out" in c:
                m, where = resolve(c["out"], bases, image_base, c["in"])
                c["mem_out"] = {f"{a:x}": v for a, v in m.items()}
                c["mem_types"] = {f"{a:x}": f["types"].get(p, "i32") for p, a in where.items()}
        snap = dwords(c.get("_rng") or [])     # range state so far: post ranges keep only the dwords a callee changed
        side = {"mem": [[f"{a:x}", r.hex()] for a, r in c.get("_rng") or []], "post": {}}
        cl = []
        for d in sorted(kids.get(c["id"], []), key=lambda d: d["id"]):
            e = {k: d.get(k) for k in ("fn", "id", "ecx", "esp", "args", "eax", "edx", "st0")}
            if f and d.get("_post") and d["_post"][2] and "in" in c:
                now = dwords(d["_post"][2])
                ch = {f"{a:x}": v for a, v in now.items() if snap.get(a) != v}
                snap.update(now)
                if ch:
                    side["post"][str(len(cl))] = ch
            if f and d.get("_post") and d["_post"][0] and "in" in c:
                nr, rv = d["_post"][:2]
                vals = {p: (rv[k] if rv[-1] >> k & 1 else None) for k, p in enumerate(f["ret"][:nr])}
                bases = {"ecx": c["ecx"], "sp": c.get("esp"), "eax": d.get("eax"),
                         **{f"a{k}": a for k, a in enumerate(c["args"])}}
                m, _ = resolve(vals, bases, image_base, c["in"])
                e["mem_post"] = {f"{a:x}": v for a, v in m.items()}
                e["post"] = vals
            if f and d.get("_pre") and d["_pre"][0] and "in" in c:
                # the same paths read just before the call (eax paths have no meaning there): replay checks the
                # kernel's own writes against them, so a wrong write the callee's post state would cover is still seen
                nr, rv = d["_pre"][:2]
                vals = {p: (rv[k] if rv[-1] >> k & 1 else None) for k, p in enumerate(f["ret"][:nr])
                        if not p.startswith("eax")}
                bases = {"ecx": c["ecx"], "sp": c.get("esp"), **{f"a{k}": a for k, a in enumerate(c["args"])}}
                m, where = resolve(vals, bases, image_base, c["in"])
                e["mem_pre"] = {f"{a:x}": v for a, v in m.items()}
                e["pre_types"] = {f"{a:x}": t for p, a in where.items() if (t := f["types"].get(p, "i32")) != "i32"}
            cl.append(e)
        c["callees"] = cl
        if side["mem"] or side["post"]:
            c["_side"] = side
    for c in calls.values():
        for k in ("_post", "_pre", "_rng"):
            c.pop(k, None)
        if cases is not None and c["id"] not in cases:
            c["_kid_only"] = True     # decoded for its caller's case only (see pick)
    return calls


def _write(path, lines):
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w") as o:
        o.writelines(lines)
    os.replace(tmp, path)


def read(spec, bin, out_dir):
    """Decode recording bin (made with spec) into out_dir/<fn>.jsonl and <fn>.regions. Returns the summary line."""
    calls = decode(spec, bin)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    by = collections.defaultdict(list)
    for c in sorted(calls.values(), key=lambda c: c["id"]):
        by[c["fn"]].append(c)
    for fn, cs in by.items():
        # callee-only records appear inside their callers' cases; they are not cases themselves
        cs = [c for c in cs if not c.get("callee_only") and not c.pop("_kid_only", False)]
        if not cs:
            continue
        # at most PER_PATH cases per (branch path, callee order, complete), spread evenly over the battle
        grp = collections.defaultdict(list)
        for c in cs:
            grp[(tuple(c.get("blocks") or ()), tuple(x.get("fn") for x in c.get("callees") or ()),
                 bool(c.get("complete")))].append(c)
        keep = {id(g[i * len(g) // min(PER_PATH, len(g))]) for g in grp.values() for i in range(min(PER_PATH, len(g)))}
        cs = [c for c in cs if id(c) in keep]
        sides = [dict(id=c["id"], **c.pop("_side")) for c in cs if "_side" in c]
        _write(out / f"{fn}.jsonl", [json.dumps(c) + "\n" for c in cs])
        if sides:
            _write(out / f"{fn}.regions", [json.dumps(x) + "\n" for x in sides])
    return (f"{len(calls)} calls; " + " ".join(f"{fn}:{len(cs)}" for fn, cs in sorted(by.items())) +
            f" ; incomplete {sum(not c.get('complete') for c in calls.values())}")


# ---------------------------------------------------------------------------------------------------------------- spec

ELEM = {"char": 1, "byte": 1, "bool": 1, "undefined": 1, "undefined1": 1, "uchar": 1,
        "short": 2, "ushort": 2, "word": 2, "undefined2": 2,
        "double": 8, "longlong": 8, "ulonglong": 8, "undefined8": 8}
TYPE = {"float": "f32", "double": "f64", "char": "i8", "byte": "u8", "uchar": "u8", "bool": "u8", "undefined1": "u8",
        "short": "i16", "ushort": "u16", "undefined2": "u16", "word": "u16", "uint": "u32", "dword": "u32"}


def code(t, addr):
    """Raw Ghidra C of the function at addr (hex string), comments removed; '' when there is none."""
    from .. import ghidra
    f = ghidra.decompile(t, [int(addr, 16)]).get(int(addr, 16))
    c = open(f, errors="ignore").read() if f and Path(f).exists() else ""
    return re.sub(r"/\*.*?\*/", "", c)


def spec_for(t, addr):
    """(nargs, ins, outs, callees, rets) from the decompile of addr; nargs None when there is no decompile."""
    c = code(t, addr)
    m = re.search(r"\bFUN_[0-9a-f]{8}\s*\(([^)]*)\)\s*\{", c)
    if not m:
        return None, [], [], set(), []
    params = [p.strip() for p in m.group(1).split(",") if p.strip() and p.strip() != "void"]
    body = c[m.end():]
    env, size = {}, {}
    k = 0
    for p in params:
        name = re.findall(r"(\w+)$", p)[0]
        if name == "this":
            env[name] = "ecx"
        else:
            env[name] = f"a{k}"
            k += 1
        size[name] = ELEM.get(p.split()[0], 4) if "*" in p else None
    nargs = k
    env["in_ECX"] = "ecx"
    for ty, n in re.findall(r"^\s+(\w+) (\*?\w+);", body, re.M):
        if n.startswith("*"):
            size[n[1:]] = ELEM.get(ty, 4)
    # Statements are resolved in order: a local takes its latest assignment; a field written from a known value
    # makes later reads of that field resolve to the value, not to the stale entry path. A local assigned from a
    # call is based on the call's return ("r"): reads through it become R lines.
    reads, writes, toks, alias, field = {}, set(), {}, {}, {}
    n = [0]

    def name_for(path, real=None):
        n[0] += 1
        toks[f"Q{n[0]}_"] = path
        field[f"Q{n[0]}_"] = real or path
        return f"Q{n[0]}_"

    def tok(path, ty):
        if path in alias:
            return name_for(alias[path], path)    # value known from an earlier write: no memory read
        reads.setdefault(path, ty)
        return name_for(path)

    def base(name):
        return toks.get(name) or env.get(name)

    def off(o):
        return int(o, 16) if o.startswith("0x") else int(o)

    def step(s):
        def deref_add(m):
            ty, cast, b, sign, o = m.groups()
            p = base(b)
            if not p or sign == "-":
                return m.group(0)
            o = off(o) * (size.get(b) or 1 if not cast else 1)
            return tok(f"{p}/{o:x}", TYPE.get(ty, "i32"))

        def deref(m):
            ty, b = m.groups()
            p = base(b)
            return tok(f"{p}/0", TYPE.get(ty, "i32")) if p else m.group(0)

        def index(m):
            b, i = m.groups()
            p = base(b)
            return tok(f"{p}/{off(i) * (size.get(b) or 4):x}", "i32") if p else m.group(0)

        s = re.sub(r"&DAT_([0-9a-f]{8})\b", lambda m: name_for("g" + m.group(1).lstrip("0")), s)
        s = re.sub(r"\bDAT_([0-9a-f]{8})\b", lambda m: tok("g" + m.group(1).lstrip("0") + "/0", "i32"), s)
        s2 = re.sub(r"\*\((\w+) \*+\)\((\(int\))?(\w+) ([+-]) (0x[0-9a-f]+|\d+)\)", deref_add, s)
        s2 = re.sub(r"\*\((\w+) \*+\)(\w+)\b(?!\s*[\[(])", deref, s2)
        s2 = re.sub(r"(?<![\w)])\*(\w+)\b(?!\s*[\[(])(?!\)\s*\()",
                    lambda m: tok(f"{base(m.group(1))}/0", "i32")
                    if base(m.group(1)) and (m.group(1) in size or m.group(1) in toks) else m.group(0), s2)
        s2 = re.sub(r"\b(\w+)\[(0x[0-9a-f]+|\d+)\]", index, s2)
        return s2

    CALL = re.compile(r"^(?:\([\w ]+\*?\)\s*)?(?:FUN_[0-9a-f]{8}|\(\*+\w+\))\s*\(")
    out_lines = []
    for line in body.split("\n"):
        for _ in range(8):
            l2 = step(line)
            if l2 == line:
                break
            line = l2
        m = re.match(r"^\s*(\w+) = (?!=)(.*);\s*$", line)
        if m:
            lhs, rhs = m.group(1), m.group(2).strip()
            if lhs in toks:                                   # a field write
                writes.add(field[lhs])
                v = base(rhs) if re.fullmatch(r"\w+", rhs) else None
                if v:
                    alias[field[lhs]] = v
                else:
                    alias.pop(field[lhs], None)
            elif lhs not in ("in_ECX", "this"):               # a local (or a reassigned param)
                v = base(rhs) if re.fullmatch(r"\w+", rhs) else None
                if v:
                    env[lhs] = v
                elif CALL.match(rhs):
                    env[lhs] = "r"
                else:
                    env.pop(lhs, None)
        out_lines.append(line)
    body = "\n".join(out_lines)
    for q in re.findall(r"(Q\d+_) = (?!=)", body):
        writes.add(field[q])
    callees = set(re.findall(r"\bFUN_([0-9a-f]{8})\s*\(", body))

    def keep(p):
        return 0 < p.count("/") <= 6 and (p.split("/")[0] in ("ecx",) + tuple(f"a{i}" for i in range(10))
                                          or p.startswith("g"))
    ins = [(p, ty) for p, ty in reads.items() if keep(p)]
    outs = [(p, reads.get(p, "i32")) for p in sorted(writes) if keep(p)]
    # R: the state after each call. Reads through returned pointers, stack locals whose address is passed out, the
    # fields this function writes, then its other inputs.
    rets = [("eax" + p[1:], ty) for p, ty in reads.items() if p.startswith("r/") and p.count("/") <= 6]
    decl = dict((n, ty) for ty, n in re.findall(r"^\s+(\w+) (\w+)(?: \[\d+\])?;", c, re.M))
    dims = dict(re.findall(r"^\s+\w+ (\w+) \[(\d+)\];", c, re.M))
    for name, o in dict.fromkeys(re.findall(r"&(\w*?(?:local|Stack)_([0-9a-f]+))\b", body)):
        # a callee often fills a struct at &local_x while Ghidra declares only its first field: take 16 bytes at least
        sz = max(16, ELEM.get(decl.get(name, ""), 4) * int(dims.get(name, 1)))
        for k in range(0, min(sz, 32), 4):
            rets.append((f"sp/{(-int(o, 16) + k) & 0xFFFFFFFF:x}", TYPE.get(decl.get(name, ""), "i32")))
    for n in dict.fromkeys(re.findall(r"&param_(\d+)\b", body)):    # an arg slot a callee fills (out-param)
        rets.append((f"sp/{4 * int(n):x}", "i32"))
    if callees or "(**(code **)" in c or "(*(code *)" in c:
        seen = {p for p, _ in rets}
        rets += [(p, ty) for p, ty in outs + ins if p not in seen]
    else:
        rets = []
    rets = list({p: (p, ty) for p, ty in reversed(rets)}.values())[::-1]
    return nargs, ins, outs, callees, rets


def _block_ins(pe, start, end):
    """Instructions of the block start..end (end = its last byte), and whether the last one ends exactly at end."""
    from ..disasm import decode
    blk = decode(pe, start, end + 1 - start)
    return blk, bool(blk) and blk[-1].address + blk[-1].size == end + 1


def tail_calls(pe, start, end):
    """Calls Ghidra left out of a function body: its last block ends at end with no successor although that
    instruction does not leave the function (6524f0: the body stops at a push, the call to 7e3bc0 after it is
    missing). Execution falls through, so decode on from there to the first ret, jmp or int3. [(call addr, length)]"""
    from ..disasm import decode
    blk, whole = _block_ins(pe, start, end)
    if not whole or blk[-1].mnemonic.startswith(("ret", "jmp", "int3", "call")):
        return []    # a real end (or a call Ghidra marked non-returning)
    out = []
    for i in decode(pe, end + 1, 0x400):
        if i.mnemonic.startswith(("ret", "jmp", "int3", "hlt")):
            break
        if i.mnemonic == "call":
            out.append((f"{i.address:08x}", i.size))
    return out


def falls_through(pe, start, end):
    """Does the block start..end run on past end? Ghidra ends some bodies at a plain instruction when the next
    address starts another function (5315a0 runs on into 5315b0)."""
    blk, whole = _block_ins(pe, start, end)
    return whole and not blk[-1].mnemonic.startswith(("ret", "jmp", "int3", "call"))


def last_ins(pe, start, end):
    """The last instruction of the block start..end, or None when the bytes do not decode to it."""
    blk, whole = _block_ins(pe, start, end)
    return blk[-1] if whole else None


def block_rows(t, addrs, have):
    """Add the rekit.ghidra.blocks rows (fn, start, end, successors; or fn, 'call', site, length) of the functions
    in addrs that are not in have yet. Rows are cached in work/<target>/blocks_cache.tsv (block starts never change)."""
    import tempfile
    from .. import ghidra
    cache = t.work_dir() / "blocks_cache.tsv"
    if not have.get("_loaded"):
        have["_loaded"] = True
        if cache.exists():
            for line in open(cache):
                have.setdefault(line.split("\t", 1)[0], []).append(line)
    need = [x for x in addrs if x not in have]
    if not need:
        return
    d = Path(tempfile.mkdtemp(prefix="rk-blocks."))
    out = ghidra.blocks(t, [int(x, 16) for x in need], d / "blocks.tsv")
    got = [line if line.endswith("\n") else line + "\n" for line in open(out) if line.strip()]
    os.unlink(out)
    os.rmdir(d)
    with open(cache, "a") as f:
        f.writelines(got)
    for line in got:
        have.setdefault(line.split("\t", 1)[0], []).append(line)


def block_map(t, addrs):
    """fn -> (block starts other than the entry, in address order, first 192; [(call addr, length)])."""
    from ..nav import Index
    from ..pe import for_target
    pe = for_target(t)
    have, ix = {}, []
    block_rows(t, addrs, have)
    r, calls, seen = {}, {}, {}

    def size(a):
        if not ix:
            ix.append(Index(t))
        return ix[0].size.get(a)

    def take(fn, x, depth):
        """Add function x's blocks and call sites to fn's. When x's code runs on into the next Ghidra function, that
        function's blocks and calls belong to fn too; otherwise decode on to the first ret or jmp (tail_calls)."""
        seen.setdefault(fn, set()).add(x)
        rows = [line.rstrip("\n").split("\t") for line in have.get(x, [])]
        body = [(int(st, 16), int(e, 16)) for _, st, e, _ in rows if st != "call"]
        sites = {e for _, st, e, _ in rows if st == "call"}
        for _, st, e, y in rows:
            if st == "call":
                calls.setdefault(fn, []).append((e, int(y)))
                continue
            if st != fn:
                r.setdefault(fn, []).append(st)
            # Tail jumps Ghidra's body leaves out: jmp eax / jmp [eax+0x2c] with no jump table gets a call site (the
            # recorder records the callee of a tail jump); a jump into another function brings that function's
            # blocks and call sites into fn (the decompile shows its body inline).
            i = last_ins(pe, int(st, 16), int(e, 16))
            if i is not None and i.mnemonic == "jmp" and y == "-" and not i.op_str.startswith("0x"):
                calls.setdefault(fn, []).append((f"{i.address:08x}", i.size))
            elif i is not None and i.mnemonic.startswith("j") and i.op_str.startswith("0x") and \
                    f"{i.address:08x}" not in sites:
                tg = int(i.op_str, 16)
                nxt = f"{tg:08x}"
                if not any(a <= tg <= b for a, b in body) and nxt not in seen[fn] and depth < 3:
                    if size(tg):
                        block_rows(t, [nxt], have)
                        take(fn, nxt, depth + 1)
            if y == "-" and falls_through(pe, int(st, 16), int(e, 16)):
                nxt = f"{int(e, 16) + 1:08x}"
                if depth < 3 and size(int(nxt, 16)):
                    block_rows(t, [nxt], have)
                    take(fn, nxt, depth + 1)
                else:
                    calls.setdefault(fn, []).extend(tail_calls(pe, int(st, 16), int(e, 16)))
    for x in addrs:
        take(x, x, 0)
    return {k: (sorted(set(r.get(k, [])))[:192], sorted(set(calls.get(k, [])))) for k in set(r) | set(calls)}


def mem_ranges(miss, have):
    """{parent path: (off, len)}: one range per parent covering every read offset under it plus a margin, merged with
    the range already asked for, in 0x100 steps, at most 0x1000 bytes (hooks_rec.c REC_MAXMLEN), the 8 parents with
    the most reads (REC_MAXM). Same as ntw-ai-bridge tools/spec_repair.py ranges (T10b-3 owns that tool)."""
    old = {}
    for p, ol in have:
        o, ln = (int(x, 16) for x in ol.split(":"))
        old[p] = (o - (1 << 32) if o >= 1 << 31 else o, ln)
    offs = {}
    for p in miss:
        par, _, o = p.rpartition("/")
        if par and all(ch in "0123456789abcdef" for ch in o):
            o = int(o, 16)
            offs.setdefault(par, []).append(o - (1 << 32) if o >= 1 << 31 else o)
    out = {}
    for par, os_ in sorted(offs.items(), key=lambda kv: -len(kv[1]))[:8]:
        if par in old and all(old[par][0] <= o and o + 8 <= old[par][0] + old[par][1] for o in os_):
            continue
        lo, hi = min(os_) - 0x40, max(os_) + 0x48
        if par in old:
            lo, hi = min(lo, old[par][0]), max(hi, old[par][0] + old[par][1])
        if min(os_) >= 0:
            lo = max(lo, 0)
        lo &= ~0xF
        ln = min(0x1000, (hi - lo + 0xFF) & ~0xFF)
        out[par] = (lo, ln)
    return out


def spec_extra(t):
    """kernels/spec_extra.tsv next to [data] kernels_status: ADDR KIND(I|O|R|M) PATH TYPE (or OFF:LEN for M)."""
    extra = {}
    st = t.data_path("kernels_status")
    xp = st.parent / "spec_extra.tsv" if st else None
    if xp and xp.exists():
        for line in open(xp):
            q = line.split()
            if len(q) == 4 and not line.startswith("#"):
                extra.setdefault(q[0].lower().lstrip("0"), []).append((q[1], q[2], q[3]))
    return extra


def spec(t, addrs, cap=100000, callees=False, blocks=True, callee_cap=100000, log=None):
    """The recorder spec text for addrs (hex strings or ints). Notes per function go to log (default stderr)."""
    log = log or sys.stderr
    extra = spec_extra(t)
    a = [(f"{x:x}" if isinstance(x, int) else x.lower().replace("fun_", "").replace("0x", "")).zfill(8) for x in addrs]
    blk = block_map(t, a) if blocks else {}
    lines, done, more = [], set(), []
    for addr in a:
        nargs, ins, outs, cs, rets = spec_for(t, addr)
        if nargs is None:
            print(f"# {addr}: no decompile", file=log)
            continue
        rng = [(p, f"{o & 0xFFFFFFFF:x}", f"{ln:x}") for p, (o, ln) in mem_ranges([p for p, _ in ins + rets], []).items()]
        for kind, p, ty in extra.get(addr.lstrip("0"), []):     # gaps the judge found (spec_repair)
            if kind == "M":
                rng.append((p, *ty.split(":")))
                continue
            lst = {"I": ins, "O": outs, "R": rets}[kind]
            if all(p != q for q, _ in lst):
                lst.insert(0, (p, ty))
        # cap at the DLL's 256 paths per kind (REC_MAXP), shallow first: a deep path is useless without its prefix
        ins, outs, rets = (sorted(lst, key=lambda pt: pt[0].count("/"))[:256] for lst in (ins, outs, rets))
        lines.append(f"F {addr} {nargs} {cap}")
        lines += [f"I {p} {ty}" for p, ty in ins]
        lines += [f"O {p} {ty}" for p, ty in outs]
        lines += [f"R {p} {ty}" for p, ty in rets]
        rng = list({p: (p, o, ln) for p, o, ln in rng}.values())   # a later line for the same path replaces it
        lines += [f"M {p} {o} {ln}" for p, o, ln in rng[-8:]]       # hooks_rec.c REC_MAXM; the newest win
        bl, sites = blk.get(addr, ([], []))
        lines += [f"B {b}" for b in bl]
        lines += [f"C {ca} {n}" for ca, n in sites]
        done.add(addr)
        more += sorted(cs)
        print(f"# {addr}: nargs {nargs}, {len(ins)} in, {len(outs)} out, {len(rets)} via call returns, {len(cs)} "
              f"callees, {len(bl)} blocks, {len(sites)} call sites", file=log)
    if callees:
        for c in dict.fromkeys(more):
            if c not in done:
                nargs = spec_for(t, c)[0]
                if nargs is not None:
                    lines.append(f"F {c} {nargs} {callee_cap}")
                    done.add(c)
    return "".join(x + "\n" for x in lines)


# ---------------------------------------------------------------------------------------------------------------- cli

def add_cli(sub):
    from .. import target as T

    def do_read(a):
        print(read(a.spec, a.bin, a.out))

    def do_spec(a):
        sys.stdout.write(spec(T.load(a.target), a.addrs, cap=a.cap, callees=a.callees, blocks=not a.no_blocks,
                              callee_cap=a.callee_cap))

    p = sub.add_parser("rec", help="NTW call recordings: decode into replay cases, write recorder specs")
    s = p.add_subparsers(dest="rec_cmd", required=True)
    c = s.add_parser("read", help="decode a recording into OUT/<fn>.jsonl cases and <fn>.regions")
    c.add_argument("spec")
    c.add_argument("bin")
    c.add_argument("out")
    c.set_defaults(func=do_read)
    c = s.add_parser("spec", help="recorder spec for functions, from their Ghidra decompiles")
    c.add_argument("addrs", nargs="+")
    c.add_argument("--cap", type=int, default=100000)
    c.add_argument("--callee-cap", type=int, default=100000)
    c.add_argument("--callees", action="store_true")
    c.add_argument("--no-blocks", action="store_true")
    c.set_defaults(func=do_spec)
