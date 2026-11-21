"""Run pure eu5.exe 1.4.9 functions in a CPU emulator (unicorn), to test Python ports without the game.

    from emu import Emu
    e = Emu()
    obj = e.alloc(qwords=[0, 1318920])          # a lambda object: vtable slot, captures at +8...
    out = e.alloc(8); x = e.alloc(qwords=[v])
    e.call(0x1482534d0, obj, out, x); e.q(out)

Only code that does not touch globals written at run time, TLS or the heap gives the engine's answer.
Run with ~/tools/eu5re/.venv/bin/python (unicorn lives there).
"""
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, UcError
from unicorn.x86_const import (UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
                               UC_X86_REG_RAX, UC_X86_REG_RIP)
from eupe import image, BASE

STACK, STACK_SZ = 0x7ff000000000, 0x100000
HEAP, HEAP_SZ = 0x7fe000000000, 0x1000000
RET = 0x7fd000000000


class Emu:
    def __init__(self):
        f, secs, *_ = image()
        self.u = u = Uc(UC_ARCH_X86, UC_MODE_64)
        top = max(va + max(vs, rs) for va, vs, ro, rs in secs.values())
        u.mem_map(BASE, (top + 0xfff) & ~0xfff, UC_PROT_ALL)
        u.mem_write(BASE, f[:0x1000])
        for va, vs, ro, rs in secs.values():
            u.mem_write(BASE + va, f[ro:ro + min(rs, max(vs, rs))])
        u.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        u.mem_map(HEAP, HEAP_SZ, UC_PROT_ALL)
        u.mem_map(RET, 0x1000, UC_PROT_ALL)
        u.mem_write(RET, b'\xf4')
        self.brk = HEAP

    def alloc(self, size=0, qwords=()):
        size = max(size, 8 * len(qwords), 8)
        p = self.brk
        self.brk += (size + 15) & ~15
        self.u.mem_write(p, b'\0' * size)
        for i, v in enumerate(qwords):
            self.u.mem_write(p + 8 * i, struct.pack('<q', v))
        return p

    def q(self, p, i=0):
        return struct.unpack('<q', self.u.mem_read(p + 8 * i, 8))[0]

    def setq(self, p, v, i=0):
        self.u.mem_write(p + 8 * i, struct.pack('<q', v))

    def call(self, fn, *args, stack_args=(), limit=2_000_000):
        """Win64 call: rcx, rdx, r8, r9, then stack_args at [rsp+0x28].... Returns rax."""
        u = self.u
        sp = STACK + STACK_SZ - 0x1000
        u.mem_write(sp, struct.pack('<Q', RET))
        for i, v in enumerate(stack_args):
            u.mem_write(sp + 0x28 + 8 * i, struct.pack('<q', v))
        u.reg_write(UC_X86_REG_RSP, sp)
        for r, v in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            u.reg_write(r, v & 0xffffffffffffffff)
        try:
            u.emu_start(fn, RET, count=limit)
        except UcError as e:
            raise RuntimeError(f'{e} at {u.reg_read(UC_X86_REG_RIP):#x}')
        return u.reg_read(UC_X86_REG_RAX)
