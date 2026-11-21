"""AVX shim: unicorn has no AVX, so the VEX instructions the games use to copy tables and structs are done here.

Handled: vzeroupper and the 128/256-bit moves vmov{a,u}p{s,d}, vmovdq{a,u}. Register state lives in unicorn's YMM
registers (unicorn stores all 256 bits even though it cannot execute VEX code). A VEX write to an xmm register
clears bits 128 to 255, as on hardware. Decoding goes through rekit.disasm.decode_at on the module image, so the
shim works on code inside the image (where the games' AVX code is).
"""
import re

from unicorn import x86_const as ux

from .. import disasm

MOVES = {"vmovaps", "vmovups", "vmovdqu", "vmovdqa", "vmovapd", "vmovupd"}
MEM_RE = re.compile(r"(?:([fg]s):)?\[([^\]]+)\]")


def _reg(name):
    return getattr(ux, "UC_X86_REG_" + name.upper())


def _ea(emu, text, rip_next):
    """Effective address of a memory operand like 'ymmword ptr [rcx + rax*8 - 0x20]'."""
    m = MEM_RE.search(text)
    seg, inner = m.group(1), m.group(2).replace(" - ", " + -")
    a = 0
    for t in inner.split(" + "):
        t = t.strip()
        neg = t.startswith("-")
        t = t.lstrip("-")
        if t[0].isdigit():
            v = int(t, 0)
        elif "*" in t:
            r, k = t.split("*")
            v = emu.u.reg_read(_reg(r)) * int(k, 0)
        else:
            v = rip_next if t in ("rip", "eip") else emu.u.reg_read(_reg(t))
        a += -v if neg else v
    if seg:
        a += emu.u.reg_read(_reg(seg + "_base"))
    return a & emu.mask


def _ymm(name):
    """'xmm3' or 'ymm3' -> the YMM register constant."""
    return _reg("ymm" + name[3:])


def step(emu):
    """Execute the invalid instruction at the current pc if it is one the shim knows. True when done (pc advanced)."""
    u = emu.u
    pc = u.reg_read(emu.R_IP)
    line = disasm.decode_at(emu.pe, emu.pref(pc)) if emu.in_image(pc) else None
    if line is None:
        return False
    nxt = pc + line.size
    m = line.mnemonic
    nregs = 16 if emu.bits == 64 else 8
    if m == "vzeroupper":
        for i in range(nregs):
            r = _reg(f"ymm{i}")
            u.reg_write(r, u.reg_read(r) & ((1 << 128) - 1))
        u.reg_write(emu.R_IP, nxt)
        emu.avx_steps += 1
        return True
    if m not in MOVES:
        return False
    ops = [o.strip() for o in line.op_str.split(", ")]
    if len(ops) != 2:
        return False
    dst, src = ops
    n = 32 if "ymm" in line.op_str else 16
    if "[" in src:
        data = emu.read(_ea(emu, src, nxt), n)
    else:
        data = u.reg_read(_ymm(src)).to_bytes(32, "little")[:n]
    if "[" in dst:
        emu.write(_ea(emu, dst, nxt), data)
    else:
        u.reg_write(_ymm(dst), int.from_bytes(data, "little"))
    u.reg_write(emu.R_IP, nxt)
    emu.avx_steps += 1
    return True
