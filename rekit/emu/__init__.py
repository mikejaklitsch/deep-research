"""The one emulator (unicorn) for x86 and x64 functions of a target, over a memory backend.

    from rekit.emu import Emulator, Image, Frozen, for_target
    x = for_target("eu5-1.4.9")                          # Image backend: the exe at its preferred base
    c = x.alloc(0x100, qwords=[p0, p1, p2, p3, p4]); out = x.alloc(8)
    x.call(0x147e97210, c, out, v); x.q(out)

    x = Emulator(Frozen.from_case(pe, row), overlays={rsp: stack_bytes})   # a saved snapshot case
    x.call(0x14819b960, obj, out, p3, p4, stack=[r14, r12], stop={0x141b82b60: cb}, peek=True)

Addresses: callers pass preferred-base VAs (Ghidra addresses); call() and g() move them to the backend's runtime
base. An address outside the image (a vtable slot read from memory, a heap pointer) is used as is.
Pages are mapped on first touch from the backend; writes stay in the emulator. A page the backend cannot serve is
appended to `missing` and the access faults. record=True keeps every page read in `record` (a case snapshot).
Calling conventions: x64 Win64 (rcx, rdx, r8, r9, then the stack at rsp+0x28); x86 cdecl or stdcall (all on the
stack), thiscall (ecx, then stack), fastcall (ecx, edx, then stack). The callee's cleanup does not matter: the call
ends when it returns to a sentinel address. VEX moves and vzeroupper run through the AVX shim (avx.py).
A call that has not returned when `limit` instructions have run raises (NoReturn), naming where it was.
Thread block (x64): a backend without a TEB (Image) gets a scratch one whose stack base and limit are the emulator's
stack, so __chkstk and other gs:/fs: stack reads work without a stub.
Code written through write() or alloc() is flushed from unicorn's translation cache, so a stub rewritten at a
reused heap address runs its new bytes (raw u.mem_write does not flush: use write()).
"""
import struct

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_PROT_ALL, UC_HOOK_MEM_UNMAPPED, UC_HOOK_CODE, UcError
from unicorn import x86_const as ux

from . import avx
from .backends import PAGE, Frozen, Image, decode_pages, encode_pages  # noqa: F401

# Scratch regions: (stack, stack size, heap, heap size, return sentinel) per bitness, away from game memory.
LAYOUT = {
    64: (0x7ff0_0000_0000 - 0x200000, 0x100000, 0x7ff0_0000_0000 - 0x2000000, 0x1000000, 0x7ff0_0000_0000 - 0x3000000),
    32: (0x7f000000, 0x100000, 0x7e000000, 0x1000000, 0x7d000000),
}
TEB_OFF = 0x2000      # the scratch TEB lives in the sentinel's mapping, this far past the return address


class NoReturn(RuntimeError):
    """The called function did not return within the instruction limit (a loop, or a jump into data)."""
ARGREGS = {64: ("rcx", "rdx", "r8", "r9"), "thiscall": ("ecx",), "fastcall": ("ecx", "edx"), "cdecl": (),
           "stdcall": ()}


def _r(name):
    return getattr(ux, "UC_X86_REG_" + name.upper())


class Emulator:
    def __init__(self, backend, overlays=None, tid=None, record=False):
        self.backend = backend
        self.pe = backend.pe
        self.bits = self.pe.bits
        self.mask = (1 << self.bits) - 1
        self.psize = self.bits // 8
        self.chunk = getattr(backend, "chunk", PAGE)
        self.R_IP, self.R_SP, self.R_AX = (_r(n) for n in (("rip", "rsp", "rax") if self.bits == 64
                                                          else ("eip", "esp", "eax")))
        self.stack, self.stack_sz, self.heap, self.heap_sz, self.ret = LAYOUT[self.bits]
        self.u = u = Uc(UC_ARCH_X86, UC_MODE_64 if self.bits == 64 else UC_MODE_32)
        u.mem_map(self.stack, self.stack_sz, UC_PROT_ALL)
        u.mem_map(self.heap, self.heap_sz, UC_PROT_ALL)
        u.mem_map(self.ret, 4 * PAGE, UC_PROT_ALL)
        u.mem_write(self.ret, b"\xf4")
        self.brk = self.heap
        self.mapped = set()
        self.record = {} if record else None
        self.missing = []
        self.stopped = None
        self.avx_steps = 0
        for a, data in (overlays or {}).items():
            self._ensure(a, len(data), fill_missing=True)
            u.mem_write(a, data)
        u.hook_add(UC_HOOK_MEM_UNMAPPED, self._fault)
        teb = backend.teb(tid) or (self._scratch_teb() if self.bits == 64 else 0)   # x86 FS needs a GDT: not done
        if teb:
            u.reg_write(ux.UC_X86_REG_GS_BASE if self.bits == 64 else ux.UC_X86_REG_FS_BASE, teb)

    def _scratch_teb(self):
        """An NT_TIB at ret + TEB_OFF: ExceptionList -1, StackBase and StackLimit the scratch stack, Self."""
        teb, ps = self.ret + TEB_OFF, self.psize
        fmt = "<Q" if ps == 8 else "<I"
        for i, v in enumerate((self.mask, self.stack + self.stack_sz, self.stack)):
            self.u.mem_write(teb + ps * i, struct.pack(fmt, v))
        self.u.mem_write(teb + 6 * ps, struct.pack(fmt, teb))
        return teb

    # ---- addresses ----------------------------------------------------------------------------------------------
    def in_pref(self, va):
        return self.pe.base <= va < self.pe.base + self.pe.size_of_image

    def in_image(self, addr):
        """addr is a runtime address inside the module."""
        return self.backend.base <= addr < self.backend.base + self.pe.size_of_image

    def g(self, va):
        """Runtime address of a preferred-base VA (a global or function given by its Ghidra address)."""
        return va - self.pe.base + self.backend.base

    def pref(self, addr):
        """Preferred-base VA of a runtime address inside the module."""
        return addr - self.backend.base + self.pe.base

    # ---- memory -------------------------------------------------------------------------------------------------
    def _page(self, pg):
        d = self.backend.read_page(pg)
        if d is not None and self.record is not None:
            self.record[pg] = d
        return d

    def _ensure(self, addr, n, fill_missing=False):
        """Map the chunks covering [addr, addr + n) from the backend. False when a page there is unavailable
        (it is added to missing) unless fill_missing, which maps it as zeros (pages under an overlay)."""
        C = self.chunk
        for c in range(addr & ~(C - 1), (addr + max(n, 1) + C - 1) & ~(C - 1), C):
            if c in self.mapped:
                continue
            pages = {p: self._page(p) for p in range(c, c + C, PAGE)}
            need = [p for p in pages if p <= addr + n - 1 and p + PAGE > addr]
            if not fill_missing and any(pages[p] is None for p in need):
                self.missing.append(max(addr, next(p for p in need if pages[p] is None)))
                return False
            self.u.mem_map(c, C, UC_PROT_ALL)
            self.mapped.add(c)
            for p, d in pages.items():
                if d:
                    self.u.mem_write(p, d)
        return True

    def _fault(self, u, access, addr, size, value, _):
        if addr < 0x10000 or addr >= (0x8000_0000_0000 if self.bits == 64 else 1 << 32):
            self.missing.append(addr)
            return False
        return self._ensure(addr, size)

    def read(self, addr, n):
        try:
            return bytes(self.u.mem_read(addr, n))
        except UcError:
            if not self._ensure(addr, n):
                raise RuntimeError(f"no memory at {addr:#x} (backend has no page)")
            return bytes(self.u.mem_read(addr, n))

    def write(self, addr, data):
        try:
            self.u.mem_write(addr, bytes(data))
        except UcError:
            self._ensure(addr, len(data), fill_missing=True)
            self.u.mem_write(addr, bytes(data))
        self.u.ctl_remove_cache(addr, addr + max(len(data), 1))

    def q(self, addr):
        return struct.unpack("<q", self.read(addr, 8))[0]

    def d(self, addr):
        return struct.unpack("<i", self.read(addr, 4))[0]

    def w(self, addr):
        return struct.unpack("<h", self.read(addr, 2))[0]

    def b(self, addr):
        return self.read(addr, 1)[0]

    def ptr(self, addr):
        return int.from_bytes(self.read(addr, self.psize), "little")

    def setq(self, addr, v):
        self.write(addr, struct.pack("<Q", v & (1 << 64) - 1))

    def setd(self, addr, v):
        self.write(addr, struct.pack("<I", v & 0xffffffff))

    def alloc(self, n=8, qwords=()):
        """Zeroed scratch memory (16-byte aligned), optionally starting with the given qwords."""
        n = max(n, 8 * len(qwords), 8)
        p = self.brk
        self.brk += (n + 15) & ~15
        if self.brk > self.heap + self.heap_sz:
            raise RuntimeError("emulator heap full (call reset_heap between runs)")
        self.u.mem_write(p, b"\0" * n)
        for i, v in enumerate(qwords):
            self.u.mem_write(p + 8 * i, struct.pack("<Q", v & (1 << 64) - 1))
        self.u.ctl_remove_cache(p, p + n)
        return p

    def stub(self, va, fn=None):
        """Replace the function at va by a `ret` and run fn(emu) first (its non-None result goes to rax/eax).
        The hook stays for the emulator's life; use it for callees whose result a judge case supplies."""
        a = self.g(va) if self.in_pref(va) else va
        self.write(a, b"\xc3")

        def h(uc, addr, size, _):
            v = fn(self) if fn else None
            if v is not None:
                uc.reg_write(self.R_AX, v & self.mask)
        self.u.hook_add(UC_HOOK_CODE, h, begin=a, end=a)

    def reset_heap(self):
        self.brk = self.heap

    # ---- registers ----------------------------------------------------------------------------------------------
    def reg(self, r):
        """A register (unicorn constant or name like 'r8') as a signed value of the register's width."""
        if isinstance(r, str):
            name, r = r, _r(r)
        else:
            name = ""
        v = self.u.reg_read(r)
        w = 32 if name.startswith("e") or (self.bits == 32 and not name) else 64
        v &= (1 << w) - 1
        return v - (1 << w) if v >> (w - 1) else v

    # ---- calls --------------------------------------------------------------------------------------------------
    def call(self, va, *args, stack=(), conv="cdecl", stop=None, peek=False, limit=5_000_000):
        """Call va (a preferred-base VA, or a runtime address outside the image) and return the signed result.
        stop = {va: callback(emu)}: when execution reaches va the callback runs, emu.stopped = (va, its result),
        and the call ends there (peek=True: it goes on to the return)."""
        u, ps = self.u, self.psize
        if self.bits == 64:
            regs, onstack = ARGREGS[64], list(args[4:]) + list(stack)
            sp, first = self.stack + self.stack_sz - 0x8000, 0x28
        else:
            regs = ARGREGS[conv]
            onstack = list(args[len(regs):]) + list(stack)
            sp, first = self.stack + self.stack_sz - 0x8000, 4
        fmt = "<Q" if ps == 8 else "<I"
        u.mem_write(sp, struct.pack(fmt, self.ret))
        for i, v in enumerate(onstack):
            u.mem_write(sp + first + ps * i, struct.pack(fmt, v & self.mask))
        u.reg_write(self.R_SP, sp)
        for r, v in zip(regs, args):
            u.reg_write(_r(r), v & self.mask)
        hooks = []
        self.stopped = None
        for sva, cb in (stop or {}).items():
            a = self.g(sva) if self.in_pref(sva) else sva

            def h(uc, addr, size, _, cb=cb, sva=sva):
                self.stopped = (sva, cb(self))
                if not peek:
                    uc.emu_stop()
            hooks.append(u.hook_add(UC_HOOK_CODE, h, begin=a, end=a))
        pc = self.g(va) if self.in_pref(va) else va
        try:
            while True:
                try:
                    u.emu_start(pc, self.ret, count=limit)
                    ip = u.reg_read(self.R_IP)
                    if ip != self.ret and (peek or self.stopped is None):
                        where = self.pref(ip) if self.in_image(ip) else ip
                        what = "in the image" if self.in_image(ip) else (
                            "in heap data" if self.heap <= ip < self.heap + self.heap_sz else "outside the image")
                        raise NoReturn(f"did not return within {limit} instructions: at {where:#x} ({what})")
                    break
                except UcError as e:
                    if (peek or self.stopped is None) and "INSN_INVALID" in str(e) and avx.step(self):
                        pc = u.reg_read(self.R_IP)
                        continue
                    ip = u.reg_read(self.R_IP)
                    where = self.pref(ip) if self.in_image(ip) else ip
                    raise RuntimeError(f"{e} at {where:#x} missing={[hex(m) for m in self.missing[-3:]]}")
        finally:
            for hk in hooks:
                u.hook_del(hk)
        v = u.reg_read(self.R_AX) & self.mask
        return v - (1 << self.bits) if v >> (self.bits - 1) else v


def for_target(name=None, overlays=None):
    """Emulator over the Image backend of a target (name, Target, or None for $RK_TARGET)."""
    from .. import target as T
    from ..pe import for_target as pe_for
    t = name if isinstance(name, T.Target) else T.load(name)
    return Emulator(Image(pe_for(t)), overlays)


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from ..cli import hexaddr, fmt

    p = sub.add_parser("emu", help="emulate a function on the exe image").add_subparsers(dest="cmd", required=True)

    def call(a):
        x = for_target(a.target)
        r = x.call(hexaddr(a.addr), *(int(v, 0) for v in a.args), conv=a.conv, limit=a.limit)
        print(f"{r} {fmt(r & x.mask)}")
    c = p.add_parser("call", help="call ADDR with integer args (Image backend); prints the return value")
    c.add_argument("addr")
    c.add_argument("args", nargs="*")
    c.add_argument("--conv", default="cdecl", choices=["cdecl", "stdcall", "thiscall", "fastcall"],
                   help="x86 calling convention (x64 is always Win64)")
    c.add_argument("--limit", type=int, default=5_000_000)
    c.set_defaults(func=call)
