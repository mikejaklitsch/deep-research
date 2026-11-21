"""Run eu5.exe functions in unicorn on the memory of the running (paused) game. Windows Python only.

Memory is read from the live process page by page on first touch (ReadProcessMemory), so pointers, defines and
singletons are the live ones. Writes stay inside the emulator. GS points at the game's main thread TEB, so TLS
reads see the main thread's values. The game must stay paused while this runs, or reads mix two states.

    lv = Live()                       # finds eu5.exe
    x = lv.ctx(overlays)              # fresh emulator; overlays = {addr: bytes} replace live memory (stack copies)
    rax = x.call(lv.base + rva, a1, a2, a3, a4, stack=[a5, a6], stop={lv.base + 0x1b82b60: cb})
"""
import ctypes
import ctypes.wintypes as wt
import struct

from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, UC_HOOK_MEM_UNMAPPED, UC_HOOK_CODE, UcError,
                     UC_HOOK_INSN_INVALID)
import capstone
from capstone import x86_const as cx
from unicorn import x86_const as ux
from unicorn.x86_const import (UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
                               UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_GS_BASE)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
PAGE = 0x1000
CHUNK = 0x10000
STACK, STACK_SZ = 0x7ff0_0000_0000 - 0x200000, 0x100000
HEAP, HEAP_SZ = 0x7ff0_0000_0000 - 0x2000000, 0x1000000
RET = 0x7ff0_0000_0000 - 0x3000000


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_char * 260)]


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD), ("modBaseAddr", ctypes.c_void_p),
                ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE), ("szModule", ctypes.c_char * 256),
                ("szExePath", ctypes.c_char * 260)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", wt.DWORD)]


class THREAD_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_long), ("TebBaseAddress", ctypes.c_void_p),
                ("UniqueProcess", ctypes.c_void_p), ("UniqueThread", ctypes.c_void_p),
                ("AffinityMask", ctypes.c_size_t), ("Priority", ctypes.c_long), ("BasePriority", ctypes.c_long)]


k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.OpenProcess.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]


def _snap(flags, pid=0):
    return k32.CreateToolhelp32Snapshot(flags, pid)


class Live:
    def __init__(self, exe=b"eu5.exe", require=True):
        h = _snap(2)
        pe = PROCESSENTRY32(dwSize=ctypes.sizeof(PROCESSENTRY32))
        self.pid = None
        ok = k32.Process32First(h, ctypes.byref(pe))
        while ok:
            if pe.szExeFile.lower() == exe:
                self.pid = pe.th32ProcessID
            ok = k32.Process32Next(h, ctypes.byref(pe))
        k32.CloseHandle(h)
        if not self.pid:
            if require:
                raise SystemExit("eu5.exe is not running")
            self.base, self.teb, self.h = 0x140000000, 0, None   # snapshot replay only (1.4.9 image base unused)
            return
        self.h = k32.OpenProcess(0x0410, False, self.pid)
        h = _snap(0x18, self.pid)
        me = MODULEENTRY32(dwSize=ctypes.sizeof(MODULEENTRY32))
        ok = k32.Module32First(h, ctypes.byref(me))
        while ok:
            if me.szModule.lower() == exe:
                self.base, self.size = me.modBaseAddr, me.modBaseSize
            ok = k32.Module32Next(h, ctypes.byref(me))
        k32.CloseHandle(h)
        self.teb = self._main_teb()

    def teb_of(self, tid):
        th = k32.OpenThread(0x0040, False, tid)
        tbi = THREAD_BASIC_INFORMATION()
        ntdll.NtQueryInformationThread(th, 0, ctypes.byref(tbi), ctypes.sizeof(tbi), None)
        k32.CloseHandle(th)
        return tbi.TebBaseAddress

    def _main_teb(self):
        h = _snap(4)
        te = THREADENTRY32(dwSize=ctypes.sizeof(THREADENTRY32))
        tid = None
        ok = k32.Thread32First(h, ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == self.pid and tid is None:
                tid = te.th32ThreadID
            ok = k32.Thread32Next(h, ctypes.byref(te))
        k32.CloseHandle(h)
        th = k32.OpenThread(0x0040, False, tid)
        tbi = THREAD_BASIC_INFORMATION()
        ntdll.NtQueryInformationThread(th, 0, ctypes.byref(tbi), ctypes.sizeof(tbi), None)
        k32.CloseHandle(th)
        return tbi.TebBaseAddress

    def read(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t()
        if not k32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def frozen(self, pages, base, teb):
        """A source that serves only the saved pages {page_addr: bytes} (a case snapshot) instead of the game."""
        return Frozen(pages, base, teb)

    def ctx(self, overlays=None, tid=None, record=False):
        """tid: run with that game thread's TEB in GS (TLS). Default is the main thread.
        record=True: map page by page and keep every page read in ctx.record (a case snapshot)."""
        x = Ctx(self, overlays or {}, self.teb_of(tid) if tid else self.teb)
        if record:
            x.chunk, x.record = PAGE, {}
        return x


class Frozen:
    """Memory source for replay from a snapshot: the pages a case recorded. Same interface as Live."""

    def __init__(self, pages, base, teb):
        self.base, self.teb, self.pages = base, teb, pages
        self.chunk = PAGE

    def read(self, addr, n):
        out = b""
        while n > 0:
            pg = addr & ~(PAGE - 1)
            d = self.pages.get(pg)
            if d is None:
                return out or None
            k = min(n, pg + PAGE - addr)
            out += d[addr - pg:addr - pg + k]
            addr += k
            n -= k
        return out

    def teb_of(self, tid):
        return self.teb

    def ctx(self, overlays=None, tid=None):
        return Ctx(self, overlays or {}, self.teb)


class Ctx:
    """One emulator over live memory. Reads q/d/b work on any address the game could read."""

    def __init__(self, live, overlays, teb):
        self.lv = live
        self.chunk = getattr(live, "chunk", CHUNK)
        self.record = None   # dict: set to collect every page read from the source {page: bytes}
        self.u = u = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mapped = set()
        self.missing = []
        u.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        u.mem_map(HEAP, HEAP_SZ, UC_PROT_ALL)
        u.mem_map(RET, PAGE, UC_PROT_ALL)
        u.mem_write(RET, b"\xf4")
        self.brk = HEAP
        for a, data in overlays.items():
            self._ensure(a, len(data))
            u.mem_write(a, data)
        self.missing = []   # pages under an overlay are not missing
        u.hook_add(UC_HOOK_MEM_UNMAPPED, self._fault)
        self.ymm = {}
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        u.reg_write(UC_X86_REG_GS_BASE, teb)

    def _ensure(self, addr, n):
        C = self.chunk
        start, end = addr & ~(C - 1), (addr + n + C - 1) & ~(C - 1)
        for c in range(start, end, C):
            if c in self.mapped or any(b <= c < e for b, e, _ in self.u.mem_regions()):
                continue
            self.u.mem_map(c, C, UC_PROT_ALL)
            self.mapped.add(c)
            for p in range(c, c + C, PAGE):
                data = self.lv.read(p, PAGE)
                if data:
                    self.u.mem_write(p, data)
                    if self.record is not None:
                        self.record[p] = data
                elif self.chunk == PAGE and not isinstance(self.lv, Live):
                    self.missing.append(p)
        return True

    def _fault(self, u, access, addr, size, value, _):
        if addr < 0x10000 or addr >= 0x8000_0000_0000:
            self.missing.append(addr)
            return False
        if self.lv.read(addr & ~(PAGE - 1), 8) is None:   # Frozen: a page the snapshot lacks
            self.missing.append(addr)
            return False
        return self._ensure(addr, size)

    def _ea(self, op):
        m = op.mem
        a = m.disp
        for r, k in ((m.base, 1), (m.index, m.scale)):
            if r:
                if r == cx.X86_REG_RIP:
                    a += self._rip_next
                else:
                    a += self.u.reg_read(getattr(ux, "UC_X86_REG_" + self.cs.reg_name(r).upper())) * k
        return a & 0xffffffffffffffff

    def _avx(self, u):
        """Unicorn has no AVX. Emulate the 256-bit moves the game uses to copy tables and structs."""
        rip = u.reg_read(UC_X86_REG_RIP)
        ins = next(self.cs.disasm(bytes(u.mem_read(rip, 15)), rip), None)
        if ins is None:
            return False
        self._rip_next = rip + ins.size
        m = ins.mnemonic
        if m == "vzeroupper":
            u.reg_write(UC_X86_REG_RIP, self._rip_next)
            return True
        if m not in ("vmovaps", "vmovups", "vmovdqu", "vmovdqa", "vmovapd", "vmovupd") or len(ins.operands) != 2:
            return False
        dst, src = ins.operands
        n = 32 if "ymm" in ins.op_str else 16
        if src.type == cx.X86_OP_MEM:
            self._ensure(self._ea(src), n)
            data = bytes(u.mem_read(self._ea(src), n))
        else:
            name = self.cs.reg_name(src.reg)
            data = self.ymm.get(name[1:], b"\0" * 32)[:n]
        if dst.type == cx.X86_OP_MEM:
            self._ensure(self._ea(dst), n)
            u.mem_write(self._ea(dst), data)
        else:
            name = self.cs.reg_name(dst.reg)
            self.ymm[name[1:]] = data.ljust(32, b"\0")
            xmm = getattr(ux, "UC_X86_REG_X" + name[1:].upper())
            u.reg_write(xmm, int.from_bytes(data[:16], "little"))
        u.reg_write(UC_X86_REG_RIP, self._rip_next)
        return True

    # reads (signed), for kernels
    def _rd(self, addr, n):
        try:
            return bytes(self.u.mem_read(addr, n))
        except UcError:
            self._ensure(addr, n)
            return bytes(self.u.mem_read(addr, n))

    def q(self, addr):
        return struct.unpack("<q", self._rd(addr, 8))[0]

    def d(self, addr):
        return struct.unpack("<i", self._rd(addr, 4))[0]

    def w(self, addr):
        return struct.unpack("<h", self._rd(addr, 2))[0]

    def b(self, addr):
        return self._rd(addr, 1)[0]

    def g(self, va):
        """Live address of a global given its Ghidra address (0x14xxxxxxx)."""
        return self.lv.base + (va - 0x140000000)

    def alloc(self, n=8, qwords=()):
        p = self.brk
        self.brk += (max(n, 8 * len(qwords)) + 15) & ~15
        for i, v in enumerate(qwords):
            self.u.mem_write(p + 8 * i, struct.pack("<q", v))
        return p

    def setq(self, addr, v):
        self._ensure(addr, 8)
        self.u.mem_write(addr, struct.pack("<q", v))

    def call(self, va, *args, stack=(), stop=None, peek=False, limit=5_000_000):
        """Call the function at Ghidra address va (or a live address, for virtual calls) with Win64 args. stop = {ghidra_va: callback(ctx)}: when execution
        reaches one, the callback runs and the call ends there (peek=True: it goes on). Returns rax (signed)."""
        u = self.u
        sp = STACK + STACK_SZ - 0x8000 - 0x100 * getattr(self, "depth", 0)
        u.mem_write(sp, struct.pack("<Q", RET))
        for i, v in enumerate(stack):
            u.mem_write(sp + 0x28 + 8 * i, struct.pack("<q", v))
        u.reg_write(UC_X86_REG_RSP, sp)
        for r, v in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            u.reg_write(r, v & 0xffffffffffffffff)
        hooks = []
        self.stopped = None
        for sva, cb in (stop or {}).items():
            a = self.g(sva)

            def h(uc, addr, size, _, cb=cb, sva=sva):
                self.stopped = (sva, cb(self))
                if not peek:
                    uc.emu_stop()
            hooks.append(u.hook_add(UC_HOOK_CODE, h, begin=a, end=a))
        try:
            pc = self.g(va) if 0x140000000 <= va < 0x160000000 else va
            while True:
                try:
                    u.emu_start(pc, RET, count=limit)
                    break
                except UcError as e:
                    if (peek or self.stopped is None) and "INSN_INVALID" in str(e) and self._avx(u):
                        pc = u.reg_read(UC_X86_REG_RIP)
                        continue
                    raise RuntimeError(f"{e} at {u.reg_read(UC_X86_REG_RIP) - self.lv.base + 0x140000000:#x}"
                                       f" missing={[hex(m) for m in self.missing[-3:]]}")
        finally:
            for hk in hooks:
                u.hook_del(hk)
        v = u.reg_read(UC_X86_REG_RAX)
        return v - (1 << 64) if v >= 1 << 63 else v

    def reg(self, r):
        v = self.u.reg_read(r)
        return v - (1 << 64) if v >= 1 << 63 else v
