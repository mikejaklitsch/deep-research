"""Symbols: one labels and symbols format for every target.

    syms = for_target(t);  syms.label(0x141b82b60), syms.get(va).mark, syms.install()

File format (symbols.tsv, tab separated, '#' starts a comment line):

    addr  name  mark  anchors  verified_by

addr is hex (with or without 0x); mark is '' (described, curated), '?' (unverified scout read) or '~' (raw snippet
from notes, not a definition); anchors is a comma list (strings, callers, other builds' addresses) that locate the
symbol again; verified_by names how it was checked (probe, trace, file:line). The old two-column label files
(`addr<TAB>text`, a leading '?' or '~' in text is the mark) read unchanged, so EU5 `labels.tsv` and NTW
`re/labels.tsv` load as they are. `label()` returns the text exactly as the old files held it.

install() appends a name hook to rekit.disasm.NOTE_HOOKS, so disassembly operands that hit a symbol get its name.
"""
from dataclasses import dataclass, field

from . import disasm

MARKS = ("?", "~")
HEADER = "# addr\tname\tmark\tanchors\tverified_by   (rekit symbols; marks: '' described, '?' unverified, '~' snippet)"


@dataclass
class Symbol:
    addr: int
    name: str
    mark: str = ""
    anchors: list = field(default_factory=list)
    verified_by: str = ""
    text: str = None     # display text; for old two-column files the label exactly as written

    def __post_init__(self):
        if self.text is None:
            self.text = f"{self.mark} {self.name}" if self.mark else self.name

    @property
    def verified(self):
        return not self.mark


def parse_line(line):
    """One Symbol from a line of either format, or None for blank and comment lines."""
    if not line.strip() or line.startswith("#") or "\t" not in line:
        return None
    p = line.rstrip("\n").split("\t")
    a = int(p[0].strip().lower().removeprefix("0x"), 16)
    if len(p) != 5:                                   # old two-column label file: everything after the first tab
        text = "\t".join(p[1:])
        mark = text[:1] if text[:1] in MARKS else ""
        name = text[1:].lstrip() if mark else text
        return Symbol(a, name, mark, text=text)
    anchors = [x.strip() for x in p[3].split(",") if x.strip()]
    return Symbol(a, p[1], p[2].strip(), anchors, p[4].strip())


class Symbols:
    def __init__(self, paths=()):
        self.by_addr = {}
        for p in paths:
            self.load(p)

    def load(self, path):
        """Add every symbol in path (later files win)."""
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = parse_line(line)
                if s:
                    self.by_addr[s.addr] = s
        return self

    def __contains__(self, a):
        return a in self.by_addr

    def __len__(self):
        return len(self.by_addr)

    def get(self, a):
        return self.by_addr.get(a)

    def label(self, a, width=None):
        """The label text (old-file form, mark included), cut to width; None when unknown."""
        s = self.by_addr.get(a)
        if s is None:
            return None
        return s.text[:width] if width else s.text

    def name(self, a):
        s = self.by_addr.get(a)
        return s.name if s else None

    def set(self, sym):
        self.by_addr[sym.addr] = sym

    def write(self, path):
        """Write every symbol in the five-column format, sorted by address."""
        with open(path, "w", encoding="utf-8") as w:
            w.write(HEADER + "\n")
            for a in sorted(self.by_addr):
                s = self.by_addr[a]
                w.write(f"{a:x}\t{s.name}\t{s.mark}\t{','.join(s.anchors)}\t{s.verified_by}\n")

    def note_hook(self, pe, va):
        """NOTE_HOOKS entry: the symbol name at va, or None."""
        return self.name(va)

    def install(self):
        """Register this table's name hook in rekit.disasm.NOTE_HOOKS (once)."""
        if self.note_hook not in disasm.NOTE_HOOKS:
            disasm.NOTE_HOOKS.append(self.note_hook)
        return self


def for_target(t):
    """The target's symbols: [data] labels (old or new format) then [data] symbols, each when present."""
    paths = [p for p in (t.data_path("labels"), t.data_path("symbols")) if p and p.exists()]
    return Symbols(paths)


# ---- CLI ---------------------------------------------------------------------------------------------------------
def _cmd_get(a):
    from . import target as T
    from .cli import hexaddr, fmt
    syms = for_target(T.load(a.target))
    for x in a.addr:
        va = hexaddr(x)
        s = syms.get(va)
        if s is None:
            raise KeyError(f"no symbol at {fmt(va)}")
        print(f"{fmt(va)}\t{s.text}\t{s.mark}\t{','.join(s.anchors)}\t{s.verified_by}")


def _cmd_list(a):
    from . import target as T
    from .cli import fmt
    syms = for_target(T.load(a.target))
    for va in sorted(syms.by_addr):
        s = syms.by_addr[va]
        if not a.grep or a.grep.lower() in s.text.lower():
            print(f"{fmt(va)}\t{s.text}")


def add_cli(sub):
    p = sub.add_parser("symbols", help="labels and symbols of a target")
    s = p.add_subparsers(dest="cmd", required=True)
    g = s.add_parser("get", help="symbol at each address")
    g.add_argument("addr", nargs="+")
    g.set_defaults(func=_cmd_get)
    ls = s.add_parser("list", help="every symbol, optionally filtered by a substring")
    ls.add_argument("grep", nargs="?")
    ls.set_defaults(func=_cmd_list)
