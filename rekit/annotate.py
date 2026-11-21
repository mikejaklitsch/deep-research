"""Annotate decompiled C: names on globals, byte offsets on typed pointer steps, named magic constants, labelled
callees. Replaces tools/eu5re/annotate.py, the annotation parts of card.py and the callee labels of `ntw_nav show`.

    ann = for_target(t)              # PE strings, target symbols, and the target plugin's registrations
    ann.globals_(c_text)             # the .ann.c pass: DAT_14fb3b738/*NAI.X*/, DAT_..../*"string"*/
    ann.callees(c_text, namer)       # FUN_00583380/*label*/ (namer defaults to symbol labels)
    ann.body(c_text)                 # card view lines: locals dropped, pointer steps in bytes, magic constants named
    ann.tree(dir)                    # write <f>.ann.c next to each f_*.c newer than its .ann.c

Plugin hooks (filled by rekit/plugins/<plugin>.py `register(ann, target)`; T5b ports the EU5 and NTW data):
    ann.global_hooks   list of fn(va) -> note or None, tried in order before symbol names and strings
    ann.magic          {literal as written by Ghidra, e.g. "0x40000000": note}, applied by body()/magic_line()
"""
import importlib
import os
import re
from pathlib import Path

from . import symbols as S

# A Ghidra global: DAT_, PTR_, s_..._, LAB_ etc. or the xRam0000... form, then the address in hex.
GLOBAL_RE = r"\b((?:_?[A-Za-z]+_|[a-z]*Ram0*)({hex}))\b"
CALLEE_RE = re.compile(r"\bFUN_([0-9a-f]+)\b")
DECL = re.compile(r"^\s*(?:undefined\d*|u?longlong|u?int|u?short|char|byte|bool|float|double|code|ulong|long)\s*\**\s*"
                  r"[A-Za-z_]\w*(?:\s*\[\w+\])?;\s*$")
ELEM_SIZE = {"longlong": 8, "ulonglong": 8, "undefined8": 8, "int": 4, "uint": 4, "undefined4": 4, "float": 4,
             "short": 2, "ushort": 2, "undefined2": 2, "double": 8, "code": 8}


class Annotator:
    def __init__(self, pe=None, symbols=None):
        self.pe = pe
        self.symbols = symbols if symbols is not None else S.Symbols()
        self.global_hooks = []
        self.magic = {}
        # addresses as Ghidra prints them: x64 keeps the base's first two digits (14 + 7 for 0x140000000), x86 is 8
        # zero-padded digits
        if pe is not None and pe.bits == 64:
            b = f"{pe.base:x}"
            hexrx = b[:2] + "[0-9a-f]{%d}" % (len(b) - 2)
        else:
            hexrx = "[0-9a-f]{8}"
        self._global = re.compile(GLOBAL_RE.format(hex=hexrx))

    # ---- globals (the .ann.c pass) -------------------------------------------------------------------------------
    def global_note(self, va, prefix=""):
        """Plugin note, then symbol name (data globals only; callees are labelled by callees()), then string."""
        for h in self.global_hooks:
            n = h(va)
            if n is not None:
                return n
        if not prefix.startswith(("FUN_", "LAB_")):
            n = self.symbols.name(va)
            if n:
                return n
        if self.pe is not None:
            s = self.pe.text_at(va, 3, 80)
            if s:
                return '"' + s + '"'
        return None

    def globals_(self, text):
        def sub(m):
            n = self.global_note(int(m.group(2), 16), m.group(1))
            return m.group(1) + (f"/*{n}*/" if n else "")
        return self._global.sub(sub, text)

    # ---- callees -------------------------------------------------------------------------------------------------
    def callee_note(self, va):
        return self.symbols.label(va)

    def callees(self, text, namer=None):
        """FUN_x -> FUN_x/*note*/ where namer(va) gives a note (default: the symbol label)."""
        namer = namer or self.callee_note

        def sub(m):
            n = namer(int(m.group(1), 16))
            return m.group(0) + (f"/*{n}*/" if n else "")
        return CALLEE_RE.sub(sub, text)

    @staticmethod
    def callee_list(text, exclude=()):
        """Sorted distinct callee addresses named FUN_x in text."""
        return sorted({int(x, 16) for x in CALLEE_RE.findall(text)} - set(exclude))

    # ---- typed pointer steps and magic constants (card view) -----------------------------------------------------
    @staticmethod
    def pointer_sizes(lines):
        """{pointer name: element size} from local declarations and the signature (`longlong *p` steps 8 bytes)."""
        src = "\n".join(l for l in lines if DECL.match(l) or "(" in l[:80] and l[:1] != " ")
        ptr = {}
        for m in re.finditer(r"\b(\w+) \*(\w+)\b", src):
            if ELEM_SIZE.get(m.group(1), 0) > 1:
                ptr[m.group(2)] = ELEM_SIZE[m.group(1)]
        return ptr

    @staticmethod
    def pointer_steps(line, ptr):
        """`p + 3` on a typed pointer steps elements: append the byte offset /*= +0x18 bytes*/."""
        if not ptr:
            return line
        rx = re.compile(r"(?<![\w)*])(" + "|".join(map(re.escape, ptr)) + r") \+ (0x[0-9a-f]+|\d+)\b(?!\s*/\*)")
        return rx.sub(lambda m: f"{m.group(0)}/*= +{int(m.group(2), 0) * ptr[m.group(1)]:#x} bytes*/", line)

    def magic_line(self, line):
        """Name the first use of each registered magic constant on the line."""
        for k, v in self.magic.items():
            rx = r"(?<![\w-])" + re.escape(k) + r"\b"
            if re.search(rx, line) and f"/*{v}*/" not in line:
                line = re.sub(rx, lambda m: m.group(0) + f"/*{v}*/", line, count=1)
        return line

    def body(self, text):
        """Card view: blank lines and local declarations dropped, pointer steps in bytes, magic constants named."""
        lines = text.splitlines()
        ptr = self.pointer_sizes(lines)
        out = []
        for line in lines:
            if not line.strip() or DECL.match(line):
                continue
            out.append(self.magic_line(self.pointer_steps(line.rstrip(), ptr)))
        return out

    # ---- files ---------------------------------------------------------------------------------------------------
    def file(self, path, force=False):
        """Write <name>.ann.c next to f_<addr>.c (globals pass); skipped when the .ann.c is newer. Returns its path."""
        path = str(path)
        out = path[:-2] + ".ann.c"
        if force or not os.path.exists(out) or os.path.getmtime(out) < os.path.getmtime(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                s = f.read()
            with open(out, "w", encoding="utf-8") as w:
                w.write(self.globals_(s))
        return out

    def tree(self, d, force=False):
        """Annotate every f_*.c in directory d. Returns the number of files looked at."""
        n = 0
        for fn in sorted(os.listdir(d)):
            if fn.startswith("f_") and fn.endswith(".c") and not fn.endswith(".ann.c"):
                self.file(os.path.join(d, fn), force)
                n += 1
        return n


def load_plugin(ann, t):
    """Call rekit.plugins.<t.plugin>.register(ann, t) when that plugin exists."""
    if not getattr(t, "plugin", ""):
        return ann
    try:
        mod = importlib.import_module(f"rekit.plugins.{t.plugin}")
    except ModuleNotFoundError as e:
        if e.name != f"rekit.plugins.{t.plugin}":
            raise
        return ann
    if hasattr(mod, "register"):
        mod.register(ann, t)
    return ann


def for_target(t, pe=None, symbols=None):
    from .pe import for_target as pe_for
    ann = Annotator(pe if pe is not None else pe_for(t), symbols if symbols is not None else S.for_target(t))
    return load_plugin(ann, t)


# ---- CLI ---------------------------------------------------------------------------------------------------------
def _cmd_file(a):
    from . import target as T
    ann = for_target(T.load(a.target))
    for p in a.path:
        if os.path.isdir(p):
            print(f"{ann.tree(p, a.force)} files in {p}")
        else:
            print(ann.file(p, a.force))


def _cmd_body(a):
    from . import target as T
    ann = for_target(T.load(a.target))
    text = Path(a.path).read_text(encoding="utf-8", errors="replace")
    print("\n".join(ann.body(ann.callees(text))))


def add_cli(sub):
    p = sub.add_parser("annotate", help="annotate decompiled C")
    s = p.add_subparsers(dest="cmd", required=True)
    f = s.add_parser("files", help="write .ann.c next to each f_*.c (a file or a decompile directory)")
    f.add_argument("path", nargs="+")
    f.add_argument("--force", action="store_true", help="rewrite even when the .ann.c is newer")
    f.set_defaults(func=_cmd_file)
    b = s.add_parser("body", help="card view of one decompiled file (callees labelled, steps in bytes, magic named)")
    b.add_argument("path")
    b.set_defaults(func=_cmd_body)
