"""T7e: rekit.scout against the old scout tools' golden (tests/golden/t7e_scout/README.md). Every run writes to a temp
copy of the T7a fixtures: labels and scouts_wide.md in a temp root, notes and decompiles read-only from the fixtures."""
import dataclasses
import difflib
import re
import shutil
import tempfile
from pathlib import Path

from rekit import scout, target as T

G = Path(__file__).parent / "golden/t7e_scout"
FX = Path(__file__).parent / "golden/fixtures/t7a"


def _target(root):
    t = T.load("ntw-1.3.0")
    data = dict(t.data, functions=str(FX / "root/re/coverage/functions.txt"), labels=str(root / "re/labels.tsv"),
                notes=[str(FX / "notes")], root=str(root), mention_files=[], coverage_runs=str(root / "runs/cov*_cov.txt"),
                cards=str(root / "fastsim/cards/*.md"), labs=str(FX / "labs"), kernels_src=str(root / "kernels/rs/src/k"))
    data.pop("symbols", None)
    return dataclasses.replace(t, data=data, ghidra=dict(t.ghidra, out=str(FX / "out"), typed_out=str(FX / "out_typed")))


def _golden_blocks():
    text = (G / "README.md").read_text()
    diff = re.search(r"```diff\n(.*?)```", text, re.S).group(1)
    notes = re.search(r"```text\n(.*?)```", text, re.S).group(1)
    return diff, notes


def _changes(old, new):
    """Changed label lines only, as the old diff showed them (+ new, - replaced)."""
    d = difflib.unified_diff(old, new, n=0, lineterm="")
    return "".join(l + "\n" for l in d if l[:1] in ("+", "-") and l[1:2] not in ("+", "-"))


def test_scout_matches_old_tools():
    with tempfile.TemporaryDirectory(prefix="rk-t7e.") as d:
        root = Path(d)
        (root / "re/coverage").mkdir(parents=True)
        shutil.copyfile(FX / "root/re/labels.tsv", root / "re/labels.tsv")
        orig = (FX / "root/re/labels.tsv").read_text().splitlines(keepends=False)
        t = _target(root)
        out = []
        with open(G / "replies_1.txt") as f:
            out.append(scout.save(t, f, "h55"))
        with open(G / "replies_2.txt") as f:
            out.append(scout.save(t, f, "deep"))
        with open(G / "replies_3.txt") as f:
            out.append(scout.save(t, f, "h55", out=str(root / "lines_only.md")))
        out.append(scout.labels(t, [str(G / "labels_in/h55.txt"), str(G / "labels_in/deep/6e8720.txt")]))
        want_diff, want_notes = _golden_blocks()
        assert out == ["4 labels saved", "2 labels saved", "0 labels saved", "3 saved {'M': 1, 'L': 1, 'H': 1}"], out
        assert _changes(orig, (root / "re/labels.tsv").read_text().splitlines()) == want_diff
        assert (root / "re/coverage/scouts_wide.md").read_text() == want_notes
        assert (root / "lines_only.md").read_text() == "- 64f790 (h55, M): predicate again; second reply for the same address\n"


def test_scout_save_skips_curated_labels():
    with tempfile.TemporaryDirectory(prefix="rk-t7e.") as d:
        root = Path(d)
        (root / "re/coverage").mkdir(parents=True)
        shutil.copyfile(FX / "root/re/labels.tsv", root / "re/labels.tsv")
        t = _target(root)
        curated = [l.split("\t")[0] for l in (root / "re/labels.tsv").read_text().splitlines()
                   if "\t" in l and not l.startswith("#") and not l.split("\t")[1].startswith("?")]
        assert curated, "fixture has curated labels"
        addr = curated[0]
        before = (root / "re/labels.tsv").read_text()
        assert scout.save(t, [f"{addr} | role | H | ev"], "h55") == "0 labels saved"
        assert (root / "re/labels.tsv").read_text() == before
        assert f"- {int(addr, 16):x} (h55, H): role; ev" in (root / "re/coverage/scouts_wide.md").read_text()
