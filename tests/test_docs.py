"""T15: docs/rk.md. Every `rk` line inside a code block must parse: `rk <subcommand path> --help` exits 0.
Only --help runs, so no Ghidra or Frida session starts. The file must not contain an em dash."""
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "rk.md"
EM_DASH = "—"
WORD = re.compile(r"^[a-z][a-z0-9-]*$")


def doc_commands():
    """Each `rk ...` line in a fenced code block, without its trailing '# purpose' comment."""
    out, in_code = [], False
    for line in DOC.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if in_code and line.startswith("rk "):
            out.append(line.split("  #")[0].strip())
    return out


def help_argv(line):
    """`rk <subcommand path> --help`: drop a leading -t TARGET, then keep the lowercase words (the path).
    Placeholders are upper case, so the first one ends the path; --help then stops the command before it runs."""
    toks = shlex.split(line)[1:]
    while toks and toks[0] in ("-t", "--target"):
        toks = toks[2:]
    path = []
    for t in toks:
        if not WORD.match(t):
            break
        path.append(t)
    return path + ["--help"]


def test_docs_commands_parse():
    cmds = doc_commands()
    assert cmds, "no rk commands found in docs/rk.md"
    bad = []
    for line in cmds:
        argv = help_argv(line)
        r = subprocess.run([sys.executable, "-m", "rekit.cli", *argv], cwd=ROOT, capture_output=True,
                           text=True, timeout=120)
        if r.returncode != 0:
            tail = (r.stderr or r.stdout).strip().splitlines()[-1:]
            bad.append(f"{line!r} -> rk {' '.join(argv)} exit {r.returncode} {tail}")
    assert not bad, "\n".join(bad)
    print(f"{len(cmds)} commands checked")


def test_docs_no_em_dash():
    bad = [i for i, line in enumerate(DOC.read_text(encoding="utf-8").splitlines(), 1) if EM_DASH in line]
    assert not bad, f"em dash on lines {bad}"
