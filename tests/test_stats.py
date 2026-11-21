"""T10b-5: rekit.judge.stats against goldens from the old ntw-ai-bridge tools (covreport, haiku_stats, covphase).
Inputs are frozen in tests/golden/fixtures/t10b5 (see tests/golden/t10b5/README.md)."""
import dataclasses
import glob
import gzip
import tarfile
import tempfile
from pathlib import Path

from rekit import nav, target as T
from rekit.judge.stats import covphase, covreport, covtargets, haiku, haiku_lines, index, known_entries, secs

FX = Path(__file__).parent / "golden/fixtures/t10b5"
G = Path(__file__).parent / "golden/t10b5"
FX7 = Path(__file__).parent / "golden/fixtures/t7a"


def _ix(tmp):
    """Index over the frozen functions list (gunzipped into a scratch dir)."""
    f = Path(tmp) / "functions.txt"
    f.write_text(gzip.open(FX / "functions.txt.gz", "rt", encoding="utf-8").read(), encoding="utf-8")
    return index(T.load("ntw-1.3.0"), functions=f)


def _known(ix):
    addrs = {int(x, 16) for x in gzip.open(FX / "known_addrs.txt.gz", "rt").read().split()}
    return known_entries(ix, addrs)


def _golden_lines(name):
    return (G / name).read_text(encoding="utf-8").splitlines()[:-1]      # last line is the report path


def test_stats_covreport_golden():
    ix = _ix(tempfile.mkdtemp())
    known = _known(ix)
    assert len(known) == 5238, len(known)
    cov = gzip.open(FX / "cov1_cov.txt.gz", "rt").read()
    lab = (FX / "cov1.out").read_text(encoding="utf-8")
    lines, rep, tag = covreport(ix, known, "runs/cov1_cov.txt", cov, lab, secs("14:20:49"), secs("14:22:24"))
    assert tag == "cov1"
    assert lines == _golden_lines("cov1_span.stdout"), "\n".join(lines[:5])
    assert rep == (G / "cov1_span_report.txt").read_text(encoding="utf-8")
    lines, rep, _ = covreport(ix, known, "runs/cov1_cov.txt", cov, lab)           # default span: the lab's battle
    assert lines == _golden_lines("cov1_default.stdout")


def test_stats_covreport_golden_lab2():
    ix = _ix(tempfile.mkdtemp())
    known = _known(ix)
    cov = gzip.open(FX / "cov2_cov.txt.gz", "rt").read()
    lab = (FX / "cov2.out").read_text(encoding="utf-8")
    lines, rep, tag = covreport(ix, known, "runs/cov2_cov.txt", cov, lab, secs("14:40:16"), secs("14:41:23"))
    assert tag == "cov2"
    assert lines == _golden_lines("cov2_span.stdout")
    assert rep == (G / "cov2_span_report.txt").read_text(encoding="utf-8")


def test_stats_covphase_golden():
    ix = _ix(tempfile.mkdtemp())
    known = _known(ix)
    cov = gzip.open(FX / "cov1_cov.txt.gz", "rt").read()
    out = covphase(ix, known, cov, "14:20:49", "14:21:19", "14:22:24")
    got = "\n".join(out).splitlines()                # the old tool printed each element on its own lines
    assert got == (G / "covphase.stdout").read_text(encoding="utf-8").splitlines(), got[:3]


def test_stats_haiku_golden():
    d = tempfile.mkdtemp()
    with tarfile.open(FX / "kloop_logs.tar.gz") as tf:
        tf.extractall(d, filter="data")
    paths = glob.glob(str(Path(d) / "kloop_run*.log"))
    assert paths, "no logs in the fixture"
    assert haiku_lines(haiku(paths)) == (G / "haiku_all.stdout").read_text(encoding="utf-8").splitlines()
    assert haiku_lines(haiku(paths, 14)) == (G / "haiku_since14.stdout").read_text(encoding="utf-8").splitlines()


def test_stats_covtargets_golden():
    """Marks and labels from rekit.nav.Index on the frozen t7a navigator fixtures; the old tool ran on the same files."""
    r = FX7 / "root"
    t = T.load("ntw-1.3.0")
    data = dict(t.data, functions=str(r / "re/coverage/functions.txt"), labels=str(r / "re/labels.tsv"),
                notes=[str(FX7 / "notes")], root=str(r), mention_files=[])
    data.pop("symbols", None)
    ix = nav.Index(dataclasses.replace(t, data=data, ghidra=dict(t.ghidra, out=str(FX7 / "out"),
                                                                 typed_out=str(FX7 / "out_typed"))))
    labs = [(tag, gzip.open(FX / f"{tag}_cov.txt.gz", "rt").read(), (FX / f"{tag}.out").read_text(encoding="utf-8"))
            for tag in ("cov1", "cov2")]
    labs.append(("cov3", gzip.open(G / "covtargets_cov3_cov.txt.gz", "rt").read(),
                 (G / "covtargets_cov3.out").read_text(encoding="utf-8")))
    got = covtargets(ix, labs)
    assert got == (G / "covtargets.stdout").read_text(encoding="utf-8").splitlines(), "\n".join(got[:3])
