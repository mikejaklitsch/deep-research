"""MSVC RTTI for x86 and x64 PE files: classes, their vtables and the classes that own a function.

    classes(pe)                    # {class key: [vtable VA, ...]}
    vtable(pe, "std::bad_alloc")   # [(vtable VA, [slot function VA, ...]), ...]
    owners(pe, 0x147ec6750)        # [(class key, vtable VA, slot)], by vtable then slot

Class keys are the decorated type descriptor names without ".?AV" (or ".?AU") and "@@": "CJominiTrigger",
"bad_alloc@std". Lookups also accept the C++ spelling "std::bad_alloc". An object locator names the complete class,
so a secondary vtable of a derived class is listed under that class, as the old tools did.

The index comes from the type descriptors (names), the complete object locators (x64: image-relative fields; x86:
absolute pointers) and the vtables whose slot -1 points at a locator; a vtable's slots run while they point into code.
Pass cache=<path> to keep the index in a JSON file keyed by the exe md5 (rk uses work/<target>/rtti.json).
"""
import json
import re
from pathlib import Path

import numpy as np

TD_NAME = re.compile(rb"\.\?A[VU][\x21-\x7e]{1,300}?@@\x00")


def _key(name):
    """Class key from a decorated name (.?AVFoo@@) or a C++ spelling (std::bad_alloc)."""
    if name.startswith(".?A"):
        return name[4:-2]
    if "::" in name:
        return "@".join(reversed(name.split("::")))
    return name


def _build(pe):
    """[(vtable VA, class key, [slot function VA])] sorted by vtable VA."""
    x64 = pe.bits == 64
    psz = pe.ptr_size
    data = [s for s in pe.sections if not s.executable and s.raw_size]
    code = [(pe.base + s.rva, pe.base + s.rva + s.vsize) for s in pe.code_sections()]

    tds = {}                                            # type descriptor VA -> class key
    for s in data:
        for m in TD_NAME.finditer(bytes(pe.bytes_of(s))):
            name_va = pe.base + s.rva + m.start()
            tds[name_va - 2 * psz] = _key(m.group(0)[:-1].decode("latin1"))   # name sits at TD + 2 pointers
    if not tds:
        return []

    # Complete object locators: pTypeDescriptor at +12 (image-relative on x64, absolute on x86).
    want = np.array(sorted(t - pe.base if x64 else t for t in tds), dtype=np.uint32)
    cols = {}                                           # locator VA -> type descriptor VA
    for s in data:
        a = pe.array(s, np.uint32)
        for i in np.nonzero(np.isin(a, want))[0]:
            col = pe.base + s.rva + 4 * int(i) - 12
            if col < pe.base or pe.u32(col) != (1 if x64 else 0):
                continue
            if x64 and pe.u32(col + 20) != col - pe.base:          # pSelf
                continue
            td = pe.base + pe.u32(col + 12) if x64 else pe.u32(col + 12)
            if td in tds:
                cols[col] = td
    if not cols:
        return []

    # Vtables: the locator pointer (absolute) sits one pointer before slot 0.
    ptr_dtype = np.uint64 if x64 else np.uint32
    col_vals = np.array(sorted(cols), dtype=ptr_dtype)
    rows = []
    for s in data:
        a = pe.array(s, ptr_dtype)
        for i in np.nonzero(np.isin(a, col_vals))[0]:
            vt = pe.base + s.rva + psz * int(i) + psz
            slots = []
            while True:
                p = pe.ptr(vt + psz * len(slots))
                if not any(lo <= p < hi for lo, hi in code):
                    break
                slots.append(p)
            rows.append((vt, tds[cols[int(a[i])]], slots))
    rows.sort()
    return rows


def index(pe, cache=None):
    """[(vtable VA, class key, [slot function VA])] sorted by vtable VA; read from and written to cache if given."""
    cache = Path(cache) if cache else None
    if cache and cache.exists():
        d = json.loads(cache.read_text(encoding="utf-8"))
        if d.get("md5") == pe.md5:
            return [(vt, n, slots) for vt, n, slots in d["vtables"]]
    rows = _build(pe)
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"md5": pe.md5, "bits": pe.bits,
                                     "vtables": [[vt, n, s] for vt, n, s in rows]}), encoding="utf-8")
    return rows


def classes(pe, cache=None):
    """{class key: [vtable VA, ...]} for every class with a complete object locator."""
    out = {}
    for vt, name, _ in index(pe, cache):
        out.setdefault(name, []).append(vt)
    return out


def _class_keys(name, keys):
    """Class keys a name refers to. A full key (with '@') is an exact lookup; a bare name matches every key whose
    part before '@' equals it."""
    key = _key(name)
    if "@" in key:
        return [key] if key in keys else []
    return sorted(k for k in keys if k.split("@")[0] == key)


def vtable(pe, name, cache=None):
    """[(vtable VA, [slot function VA, ...])] for a class, or [] when the name is unknown. A bare name that matches
    several classes raises ValueError listing the candidates."""
    idx = index(pe, cache)
    keys = _class_keys(name, {n for _, n, _ in idx})
    if len(keys) > 1:
        raise ValueError(f"{name!r} matches {len(keys)} classes, use a full name:\n  " + "\n  ".join(keys))
    if not keys:
        return []
    return [(vt, slots) for vt, n, slots in idx if n == keys[0]]


def owners(pe, func_va, cache=None):
    """[(class key, vtable VA, slot)] for every vtable slot that holds func_va."""
    hits = [(n, vt, k) for vt, n, slots in index(pe, cache) for k, s in enumerate(slots) if s == func_va]
    return sorted(hits, key=lambda h: (h[1], h[2]))


def vtables_at(pe, va, cache=None):
    """[(class key, vtable VA)] for the vtable that starts at va (a vtable address, not a function)."""
    return [(n, vt) for vt, n, _ in index(pe, cache) if vt == va]


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from .cli import hexaddr, fmt
    from . import target as T
    from .pe import for_target

    def ctx(a):
        t = T.load(a.target)
        return for_target(t), t.work_dir() / "rtti.json"

    p = sub.add_parser("rtti", help="MSVC RTTI: classes, vtables, owners").add_subparsers(dest="cmd", required=True)

    def cmd_classes(a):
        pe, cache = ctx(a)
        for name, vts in classes(pe, cache).items():
            if a.grep is None or a.grep.lower() in name.lower():
                print(name, " ".join(fmt(v) for v in vts))
    c = p.add_parser("classes", help="class keys with their vtable VAs")
    c.add_argument("--grep", help="case-insensitive substring of the class key")
    c.set_defaults(func=cmd_classes)

    def cmd_vtable(a):
        pe, cache = ctx(a)
        rows = vtable(pe, a.name, cache)
        if not rows:
            raise ValueError(f"no RTTI class {a.name!r}")
        for vt, slots in rows:
            for k, s in enumerate(slots):
                print(fmt(vt), k, fmt(s))
    c = p.add_parser("vtable", help="vtable VA, slot, function VA for each vtable of a class")
    c.add_argument("name", help="class key (CJominiTrigger, bad_alloc@std) or C++ name (std::bad_alloc)")
    c.set_defaults(func=cmd_vtable)

    def cmd_owner(a):
        pe, cache = ctx(a)
        va = hexaddr(a.addr)
        hits = [(n, vt, str(k)) for n, vt, k in owners(pe, va, cache)]
        hits += [(n, vt, "vtable") for n, vt in vtables_at(pe, va, cache)]
        if not hits:
            raise ValueError(f"no owner found for {fmt(va)}: not in any vtable slot and not a vtable address")
        for name, vt, k in hits:
            print(name, fmt(vt), k)
    c = p.add_parser("owner", help="class, vtable VA and slot for each vtable slot holding a function")
    c.add_argument("addr", help="function VA, or a vtable VA (slot reads 'vtable')")
    c.set_defaults(func=cmd_owner)
