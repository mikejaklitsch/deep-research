"""T10b-4: rk kloop / kfeed (rekit.judge.kloop) against the old ntw-ai-bridge tools/kloop.py.
Golden: tests/golden/t10b4 (capture.sh ran the old loop dry over 5 kernels with stub tools; see its README).
The same scenario runs here on a fresh mktemp copy; the final status, counter and queue rows must match.
Spec, spec repair, sentinels and the kfeed call tree run through the rekit ports; only what needs the game (rec_lab.sh),
an agent (claude), cargo (the build, and replay and mutate, which run cargo-built kernels) or Ghidra (the navigator
index) is a stub. The replay stub gives the golden's stubs/replay.json rows, as the old stub replay.py did."""
import argparse, json, os, re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
G = ROOT / "tests/golden/t10b4"


class _Index:
    """Empty navigator index, as the golden's stub tools/ntw_nav.py (and stubs/home/tools/ntw-nav: no callees)."""
    size, calls, callers = {}, {}, {}

    def mark(self, n):
        return "U"

    def func(self, a):
        return a

    def label(self, a, width=48):
        return ""

    def is_lib(self, a):
        return False


def _target():
    from rekit.target import Target
    return Target(name="dry", game="ntw", plugin="", exe=Path("/nonexistent"), md5="", module_size=0, process="")


def _replay(t, a, dirs, split="all", show=5):
    return json.loads((G / "stubs/replay.json").read_text())[a][split]


def _mutate(t, a, dirs, max_n=60):
    return {"addr": a, "killed": 8 if a == "aaa001" else 6, "n": 10, "broken": 0, "survived": []}


def _norm(text):
    return re.sub(r"_\d{4}_\d{6}", "_TIME", text)


def test_kloop_dry_5_kernels():
    from rekit.judge import kloop
    d = Path(tempfile.mkdtemp(prefix="rk-t10b4-port."))   # never deleted (no recursive delete rule)
    shutil.copytree(G / "inputs", d, dirs_exist_ok=True)
    (d / "tools").mkdir()
    shutil.copy2(G / "stubs/tools/rec_lab.sh", d / "tools")    # the only tool still run as a program
    claude = str(G / "stubs/bin/claude")
    env = dict(STUB_ROOT=str(d), STUB_REACH="aaa001,aaa005", STUB_WRITES="aaa001,aaa004")
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        cfg = kloop.Cfg(d, tools=d / "tools", nav=str(G / "stubs/home/tools/ntw-nav"),
                        cargo=str(G / "stubs/home/.cargo/bin/cargo"), index=_Index, target=_target(),
                        replay=_replay, mutate=_mutate,
                        cmd=lambda agent, brief, task: [claude, f"Follow {brief}. Task: {task}"],
                        sleep=lambda s: kloop.time.sleep(0.5))
        kloop.run(cfg, argparse.Namespace(rounds=1, jobs=2, only="", deepen=False, sentinels=False, feed=10))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    k = d / "kernels"
    assert _norm((k / "status.tsv").read_text()) == (G / "expected/status.tsv").read_text()
    assert (k / "counters.tsv").read_text() == (G / "expected/counters.tsv").read_text()
    assert (k / "queue.tsv").read_text() == (G / "expected/queue.tsv").read_text()
    assert "\n".join(sorted(os.listdir(k))) + "\n" == (G / "expected/kernels_ls.txt").read_text()


def test_kfeed_no_candidates():
    """kfeed with a navigator that finds no callees adds nothing (the old tool's '0 of 0 candidates added')."""
    import contextlib, io
    from rekit.judge import kloop
    d = Path(tempfile.mkdtemp(prefix="rk-t10b4-feed."))
    shutil.copytree(G / "inputs", d, dirs_exist_ok=True)
    kloop._use(kloop.Cfg(d, nav=str(G / "stubs/home/tools/ntw-nav"), index=_Index))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        kloop.kfeed_run(argparse.Namespace(max=10, depth=6, min_size=8, max_size=1500, dry=False, chaos=False))
        kloop.kfeed_run(argparse.Namespace(max=10, depth=3, min_size=8, max_size=1500, dry=False, chaos=True))
    assert buf.getvalue() == "0 of 0 candidates added\n0 of 0 new, 0 never-reached moved to another seed added\n"
    assert (d / "kernels/queue.tsv").read_text() == (G / "inputs/kernels/queue.tsv").read_text()
