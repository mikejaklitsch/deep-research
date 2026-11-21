"""rekit MCP server (T13): the pe, disasm and ghidra modules as tools, one target per call.

    ~/.local/share/rekit/venv/bin/python mcp/server.py        # stdio transport

Every tool takes the target name first (rekit.target.names()) and returns plain text. Errors come back as text
starting with "error:" instead of failing the call. Nothing is written to stdout here: stdout carries the protocol.
"""
import functools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.server.fastmcp import FastMCP  # noqa: E402

from rekit import disasm, ghidra  # noqa: E402
from rekit import target as T  # noqa: E402
from rekit.cli import fmt, hexaddr  # noqa: E402
from rekit.pe import for_target  # noqa: E402

mcp = FastMCP("rekit", log_level="WARNING")


def tool(fn):
    """Register fn as an MCP tool; the known error types become an 'error:' text result."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ValueError, KeyError, FileNotFoundError, RuntimeError) as e:
            return f"error: {e}"
    mcp.tool()(wrapper)
    return wrapper


def _target(name):
    """The loaded target for name. T.load exits the process on an unknown name, so check first."""
    if name not in T.names():
        raise ValueError(f"unknown target {name!r}; known: {', '.join(T.names())}")
    return T.load(name)


def _pe(name):
    return for_target(_target(name))


def _va(addr):
    return hexaddr(addr)


@tool
def targets() -> str:
    """List the known targets, with whether each game executable exists on disk."""
    rows = []
    for t in T.all_targets():
        ok = "exe ok" if t.exe.exists() else "EXE MISSING"
        rows.append(f"{t.name} {t.plugin} {ok} {t.exe}")
    return "\n".join(rows)


@tool
def pe_info(target: str) -> str:
    """Executable facts for a target: path, bitness, image base, size, md5 and the section table."""
    pe = _pe(target)
    lines = [pe.path, f"bits {pe.bits} base {fmt(pe.base)} size_of_image 0x{pe.size_of_image:x} md5 {pe.md5}"]
    for s in pe.sections:
        lines.append(f"{s.name:8s} {fmt(pe.base + s.rva)} vsize 0x{s.vsize:x} raw 0x{s.raw_size:x}"
                     f"{' X' if s.executable else ''}")
    return "\n".join(lines)


@tool
def func_of(target: str, addr: str) -> str:
    """The entry address of the function that contains addr, or 'none'."""
    va = _va(addr)
    f = _pe(target).func_of(va)
    return f"{fmt(va)} {fmt(f) if f is not None else 'none'}"


@tool
def cstr(target: str, addr: str, n: int = 200) -> str:
    """The NUL-terminated string at addr (at most n bytes), as a Python repr."""
    va = _va(addr)
    return f"{fmt(va)} {_pe(target).cstr(va, n)!r}"


@tool
def find(target: str, text: str, limit: int = 100) -> str:
    """Addresses of a C string (whole, NUL-terminated), or of raw bytes when text is 'hex:<bytes>'."""
    pe = _pe(target)
    hits = pe.find(bytes.fromhex(text[4:])) if text.startswith("hex:") else pe.find_cstr(text)
    return "\n".join(fmt(va) for va in hits[:limit]) or "no matches"


@tool
def ptrs_to(target: str, addr: str, limit: int = 20) -> str:
    """Addresses where the value addr is stored as a pointer."""
    va = _va(addr)
    hits = _pe(target).ptrs_to(va, limit=limit)
    return f"{fmt(va)} " + (" ".join(fmt(v) for v in hits) or "no pointers")


@tool
def read(target: str, addr: str, n: int) -> str:
    """n raw bytes at addr as space-separated hex."""
    return _pe(target).read(_va(addr), n).hex(" ")


@tool
def dis_around(target: str, addr: str, before: int = 40, count: int = 30) -> str:
    """Disassembly around addr; addr is marked with '=>'."""
    va = _va(addr)
    return disasm.render(disasm.around(_pe(target), va, before=before, count=count), mark=va)


@tool
def dis_span(target: str, start: str, end: str) -> str:
    """Disassembly of every instruction in [start, end)."""
    return disasm.render(disasm.span(_pe(target), _va(start), _va(end)))


@tool
def dis_before(target: str, addr: str, n: int = 6) -> str:
    """The n instructions ending with the one at addr; addr is marked with '=>'."""
    va = _va(addr)
    return disasm.render(disasm.before(_pe(target), va, n=n), mark=va)


@tool
def decompile(target: str, addrs: list[str], containing: bool = False) -> str:
    """Ghidra C for each address (the function at it, or containing it when containing is true). Slow: one Ghidra
    session per call, so batch addresses."""
    t = _target(target)
    vas = [_va(a) for a in addrs]
    paths = ghidra.decompile(t, vas, containing=containing)
    parts = []
    for va in vas:
        p = paths.get(va)
        if p is None:
            parts.append(f"== {fmt(va)}: no function\n")
        else:
            parts.append(f"== {fmt(va)} ({p.name})\n{p.read_text(encoding='utf-8', errors='replace')}")
    return "\n".join(parts)


@tool
def xrefs(target: str, addrs: list[str]) -> str:
    """Every reference to each address: 'target <- from type in function'. Needs the Ghidra project."""
    rows = ghidra.xrefs(_target(target), [_va(a) for a in addrs])
    return "\n".join(f"{fmt(to)} <- {fmt(frm)} {kind} in {fmt(fn) if fn is not None else '?'}"
                     for to, frm, kind, fn in rows) or "no references"


if __name__ == "__main__":
    mcp.run()
