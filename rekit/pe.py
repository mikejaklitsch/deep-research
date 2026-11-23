"""PE reader for x86 and x64 executables. The only module that parses PE headers.

    pe = PE(path)                      # or for_target(t): cached, with the target's function list
    pe.bits, pe.base, pe.sections      # 32 or 64; preferred image base; [Section]
    pe.u32(va), pe.cstr(va), pe.find(b"text\\0"), pe.ptrs_to(va), pe.func_of(va)

All addresses are VAs at the preferred image base. Functions: x64 from .pdata (chained unwind entries resolve to the
primary entry); x86 from a Ghidra function export (the target's data.functions: "addr size name ...").
"""
import bisect
import functools
import hashlib
import struct
from dataclasses import dataclass

import numpy as np

SCN_EXECUTE = 0x20000000


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    vsize: int
    raw_off: int
    raw_size: int
    flags: int

    @property
    def executable(self):
        return bool(self.flags & SCN_EXECUTE)


def _header(f, path):
    """(PE header offset, optional header offset, bits, ImageBase) from the first bytes of a PE file."""
    pe = struct.unpack_from("<I", f, 0x3C)[0]
    if f[pe:pe + 4] != b"PE\0\0":
        raise ValueError(f"{path}: not a PE file")
    opt = pe + 24
    bits = 64 if struct.unpack_from("<H", f, opt)[0] == 0x20B else 32
    base = struct.unpack_from("<Q", f, opt + 24)[0] if bits == 64 else struct.unpack_from("<I", f, opt + 28)[0]
    return pe, opt, bits, base


def image_base(path):
    """ImageBase from the header alone (reads 4 KB, not the whole file)."""
    with open(path, "rb") as fh:
        return _header(fh.read(0x1000), path)[3]


class PE:
    def __init__(self, path, functions_file=None):
        self.path = str(path)
        with open(self.path, "rb") as fh:
            self.data = fh.read()
        f = self.data
        pe, opt, self.bits, self.base = _header(f, self.path)
        nsec, = struct.unpack_from("<H", f, pe + 6)
        optsz, = struct.unpack_from("<H", f, pe + 20)
        self.ptr_size = self.bits // 8
        self.size_of_image, = struct.unpack_from("<I", f, opt + 56)
        dirs = opt + (112 if self.bits == 64 else 96)
        self._dirs = [struct.unpack_from("<II", f, dirs + 8 * i) for i in range(16)]
        self.sections = []
        for i in range(nsec):
            name, vs, rva, rs, ro = struct.unpack_from("<8sIIII", f, opt + optsz + 40 * i)
            flags, = struct.unpack_from("<I", f, opt + optsz + 40 * i + 36)
            self.sections.append(Section(name.rstrip(b"\0").decode("latin1"), rva, vs, ro, rs, flags))
        self._functions_file = functions_file
        self._x86_funcs = None

    # ---- address maps -------------------------------------------------------------------------------------------
    def rva(self, va):
        return va - self.base

    def va(self, rva):
        return rva + self.base

    def section(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def section_of(self, va):
        r = va - self.base
        return next((s for s in self.sections if s.rva <= r < s.rva + max(s.vsize, s.raw_size)), None)

    def text(self):
        """The main code section: .text when present, else the first executable section."""
        return self.section(".text") or next(s for s in self.sections if s.executable)

    def code_sections(self):
        return [s for s in self.sections if s.executable]

    def va2off(self, va):
        r = va - self.base
        for s in self.sections:
            if s.rva <= r < s.rva + s.raw_size:
                return r - s.rva + s.raw_off
        return None

    def off2va(self, off):
        for s in self.sections:
            if s.raw_off <= off < s.raw_off + s.raw_size:
                return off - s.raw_off + s.rva + self.base
        return None

    def bytes_of(self, sec):
        """memoryview of a section's raw bytes."""
        return memoryview(self.data)[sec.raw_off:sec.raw_off + sec.raw_size]

    # ---- reads --------------------------------------------------------------------------------------------------
    def read(self, va, n):
        """n bytes at va; bytes past a section's raw data (bss) read as zeros."""
        o = self.va2off(va)
        if o is None:
            if self.section_of(va) is None:
                raise ValueError(f"0x{va:x} is outside the image")
            return b"\0" * n
        return self.data[o:o + n]

    def _unpack(self, fmt, va):
        return struct.unpack(fmt, self.read(va, struct.calcsize(fmt)))[0]

    def u8(self, va): return self._unpack("<B", va)
    def u16(self, va): return self._unpack("<H", va)
    def u32(self, va): return self._unpack("<I", va)
    def u64(self, va): return self._unpack("<Q", va)
    def s8(self, va): return self._unpack("<b", va)
    def s16(self, va): return self._unpack("<h", va)
    def s32(self, va): return self._unpack("<i", va)
    def s64(self, va): return self._unpack("<q", va)
    def f32(self, va): return self._unpack("<f", va)
    def f64(self, va): return self._unpack("<d", va)

    def ptr(self, va):
        return self.u64(va) if self.bits == 64 else self.u32(va)

    def cstr(self, va, n=200):
        """The NUL-terminated string at va (latin1), or None when va is not in the file."""
        o = self.va2off(va)
        if o is None:
            return None
        return self.data[o:o + n].split(b"\0")[0].decode("latin1")

    def text_at(self, va, min_len=3, n=80):
        """A printable string at va of at least min_len chars, else None (for operand notes)."""
        s = self.cstr(va, n)
        if s and len(s) >= min_len and all(32 <= ord(c) < 127 for c in s):
            return s
        return None

    # ---- search -------------------------------------------------------------------------------------------------
    def find(self, pattern, sections=None, limit=None):
        """VAs of every occurrence of pattern (bytes) in the given sections (default: all)."""
        out = []
        for s in sections or self.sections:
            lo, hi = s.raw_off, s.raw_off + s.raw_size
            i = self.data.find(pattern, lo, hi)
            while i != -1:
                out.append(i - s.raw_off + s.rva + self.base)
                if limit and len(out) >= limit:
                    return out
                i = self.data.find(pattern, i + 1, hi)
        return out

    def find_cstr(self, s, limit=None):
        """VAs of the string s as a whole NUL-terminated C string (preceded by NUL or at a section start)."""
        b = s.encode() + b"\0"
        return [va for va in self.find(b, limit=None)
                if self.va2off(va) == 0 or self.data[self.va2off(va) - 1] == 0][:limit]

    def ptrs_to(self, value, sections=None, limit=None):
        """VAs where value is stored as a pointer (4 bytes on x86, 8 on x64)."""
        return self.find(struct.pack("<Q" if self.bits == 64 else "<I", value), sections, limit)

    def array(self, sec, dtype=np.uint8):
        """numpy view over a section's raw bytes (for vectorized scans)."""
        return np.frombuffer(self.data, dtype=dtype, count=sec.raw_size // np.dtype(dtype).itemsize,
                             offset=sec.raw_off)

    # ---- functions ----------------------------------------------------------------------------------------------
    @functools.cached_property
    def md5(self):
        return hashlib.md5(self.data).hexdigest()

    @functools.cached_property
    def pdata(self):
        """x64 runtime functions as an (n, 3) uint32 array of RVAs: begin, end, unwind info; sorted by begin."""
        rva, size = self._dirs[3]
        if self.bits != 64 or not size:
            return np.zeros((0, 3), dtype=np.uint32)
        o = self.va2off(self.base + rva)
        a = np.frombuffer(self.data, dtype="<u4", count=size // 4, offset=o).reshape(-1, 3)
        return a[np.argsort(a[:, 0], kind="stable")]

    def _primary(self, b, e, u):
        """Follow chained unwind info (UNW_FLAG_CHAININFO) to the primary function entry."""
        for _ in range(8):
            uo = self.va2off(self.base + (u & ~1))
            if uo is None:
                break
            flags, ncodes = self.data[uo] >> 3, self.data[uo + 2]
            if not flags & 4:
                break
            b, e, u = struct.unpack_from("<III", self.data, uo + 4 + ((ncodes + 1) & ~1) * 2)
        return b

    def _leaf_of(self, va, gap_start):
        """va lies between .pdata functions. On int3 padding: None. On code: a leaf function (no unwind info, so no
        .pdata entry); its entry is the first byte after the last int3 padding byte before va."""
        if self.read(va, 1) == b"\xcc":
            return None
        o = self.va2off(va)
        g = self.va2off(gap_start)
        if o is None or g is None:
            return None
        k = self.data.rfind(b"\xcc", g, o)
        return gap_start if k == -1 else self.off2va(k + 1)

    def _load_x86_funcs(self):
        if self._x86_funcs is None:
            starts, ends = [], []
            if self._functions_file:
                for line in open(self._functions_file, encoding="utf-8", errors="ignore"):
                    p = line.split()
                    if len(p) >= 2:
                        a = int(p[0], 16)
                        starts.append(a)
                        ends.append(a + max(int(p[1]), 1))
            order = sorted(range(len(starts)), key=starts.__getitem__)
            self._x86_funcs = ([starts[i] for i in order], [ends[i] for i in order])
        return self._x86_funcs

    def functions(self):
        """Sorted list of (start VA, end VA) of every known function (pdata entries are chunks on x64)."""
        if self.bits == 64 and len(self.pdata):
            a = self.pdata[:, :2].astype(np.uint64) + np.uint64(self.base)
            return list(zip(a[:, 0].tolist(), a[:, 1].tolist()))
        s, e = self._load_x86_funcs()
        return list(zip(s, e))

    def func_of(self, va):
        """Entry VA of the function that contains va, or None."""
        if self.bits == 64 and len(self.pdata):
            r = va - self.base
            a = self.pdata
            i = int(np.searchsorted(a[:, 0], r, side="right")) - 1
            if i < 0:
                return None
            if r >= int(a[i, 1]):
                return self._leaf_of(va, self.base + int(a[i, 1]))
            b = self._primary(int(a[i, 0]), int(a[i, 1]), int(a[i, 2]))
            return self.base + (b if b <= r else int(a[i, 0]))
        s, e = self._load_x86_funcs()
        i = bisect.bisect_right(s, va) - 1
        return s[i] if i >= 0 and va < e[i] else None


@functools.lru_cache(maxsize=4)
def _cached(exe, functions_file):
    return PE(exe, functions_file)


def for_target(t):
    """Cached PE for a target (eu5.exe takes about a second to read)."""
    f = t.data_path("functions")
    return _cached(str(t.exe), str(f) if f else None)


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from .cli import hexaddr, fmt
    from . import target as T

    def pe_of(a):
        return for_target(T.load(a.target))

    p = sub.add_parser("pe", help="PE facts: info, funcof, cstr, find, ptrs, read").add_subparsers(dest="cmd", required=True)

    def info(a):
        pe = pe_of(a)
        print(f"{pe.path}\nbits {pe.bits} base {fmt(pe.base)} size_of_image 0x{pe.size_of_image:x} md5 {pe.md5}")
        for s in pe.sections:
            print(f"{s.name:8s} {fmt(pe.base + s.rva)} vsize 0x{s.vsize:x} raw 0x{s.raw_size:x}{' X' if s.executable else ''}")
    p.add_parser("info").set_defaults(func=info)

    def funcof(a):
        pe = pe_of(a)
        for x in a.addrs:
            f = pe.func_of(hexaddr(x))
            print(f"{fmt(hexaddr(x))} {fmt(f) if f is not None else 'none'}")
    c = p.add_parser("funcof", help="function entry containing each address")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=funcof)

    def cstr(a):
        pe = pe_of(a)
        for x in a.addrs:
            print(f"{fmt(hexaddr(x))} {pe.cstr(hexaddr(x), a.n)!r}")
    c = p.add_parser("cstr", help="C string at each address")
    c.add_argument("addrs", nargs="+")
    c.add_argument("-n", type=int, default=200)
    c.set_defaults(func=cstr)

    def find(a):
        pe = pe_of(a)
        hits = pe.find(bytes.fromhex(a.pattern[4:])) if a.pattern.startswith("hex:") else pe.find_cstr(a.pattern)
        for va in hits[:a.limit]:
            print(fmt(va))
    c = p.add_parser("find", help="a C string, or hex:<bytes>")
    c.add_argument("pattern")
    c.add_argument("--limit", type=int, default=100)
    c.set_defaults(func=find)

    def ptrs(a):
        pe = pe_of(a)
        for x in a.addrs:
            print(fmt(hexaddr(x)), " ".join(fmt(v) for v in pe.ptrs_to(hexaddr(x), limit=a.limit)))
    c = p.add_parser("ptrs", help="where each value is stored as a pointer")
    c.add_argument("addrs", nargs="+")
    c.add_argument("--limit", type=int, default=20)
    c.set_defaults(func=ptrs)

    def read(a):
        pe = pe_of(a)
        print(pe.read(hexaddr(a.addr), a.n).hex(" "))
    c = p.add_parser("read", help="raw bytes")
    c.add_argument("addr")
    c.add_argument("n", type=int)
    c.set_defaults(func=read)
