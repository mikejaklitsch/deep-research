"""T15: docs. Every `rk` line inside a code block of a doc file must parse: `rk <subcommand path> --help` exits 0.
Doc files: README, best-practices, docs/, workflows/, projects/, briefs/, agents/, targets/*/README.md.
Only --help runs, so no Ghidra or Frida session starts. No doc file may contain an em dash."""
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC_GLOBS = ["README.md", "best-practices.md", "docs/*.md", "workflows/*.md", "projects/*.md", "briefs/*.md",
             "agents/*.md", "targets/*/README.md"]
EM_DASH = "\u2014"
WORD = re.compile(r"^[a-z][a-z0-9-]*$")


def doc_files():
    return sorted({p for g in DOC_GLOBS for p in ROOT.glob(g)})


def doc_commands(doc):
    """Each `rk ...` line in a fenced code block, without its trailing '# purpose' comment."""
    out, in_code = [], False
    for line in doc.read_text(encoding="utf-8").splitlines():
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
    checked, bad = 0, []
    for doc in doc_files():
        for line in doc_commands(doc):
            checked += 1
            argv = help_argv(line)
            r = subprocess.run([sys.executable, "-m", "rekit.cli", *argv], cwd=ROOT, capture_output=True,
                               text=True, timeout=120)
            if r.returncode != 0:
                tail = (r.stderr or r.stdout).strip().splitlines()[-1:]
                bad.append(f"{doc.relative_to(ROOT)}: {line!r} -> rk {' '.join(argv)} exit {r.returncode} {tail}")
    assert checked, "no rk commands found in the doc files"
    assert not bad, "\n".join(bad)
    print(f"{checked} commands in {len(doc_files())} doc files checked")


def test_docs_no_em_dash():
    bad = [f"{doc.relative_to(ROOT)}:{i}" for doc in doc_files()
           for i, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1) if EM_DASH in line]
    assert not bad, f"em dash on lines {bad}"
