"""T12: rekit.waves with a stub agent command (a shell script in a temp dir that prints one line; claude is never run).
A 3-task wave: one reply, one timeout (timeout=1), one skipped by a guard. The EU5 PASS guard on a temp translate dir."""
import tempfile
from pathlib import Path

from rekit import waves

STUB = '#!/bin/sh\ncase "$3" in *slow*) exec sleep 5;; esac\necho "reply for $3"\n'


def test_waves_wave():
    with tempfile.TemporaryDirectory(prefix="waves-") as d:
        stub = Path(d) / "agent.sh"
        stub.write_text(STUB)
        stub.chmod(0o755)
        cmd = lambda agent, brief, task: [str(stub), agent, brief, task]
        tasks = ["fast", "slow", "known"]
        guard = lambda task: "known notes" if task == "known" else None
        lines = waves.run_wave(tasks, "haiku-translator", "brief.md", jobs=3, timeout=1, cmd=cmd,
                               guard=guard).splitlines()
        assert lines == ["fast reply for fast", "slow TIMEOUT", "known SKIP known notes",
                         "wave: 3 tasks, 1 replied, 0 no reply, 1 timeout, 1 skipped"], lines
        dry = waves.plan(tasks, "haiku-translator", "brief.md", guard=guard)
        assert dry[0].startswith("claude -p --agent haiku-translator --model haiku"), dry
        assert dry[1].startswith("claude") and "Task: slow" in dry[1], dry
        assert dry[2] == "known SKIP known notes", dry


def test_waves_pass_guard():
    with tempfile.TemporaryDirectory(prefix="waves-") as d:
        Path(d, "AAAA.md").write_text("AAAA PASS 3/3\nnotes\n")
        Path(d, "BBBB.md").write_text("BBBB FAIL 1/3\n")
        g = waves.combine(waves.pass_guard(d), None)
        assert g("AAAA") == "PASS translation", g("AAAA")
        assert g("0xAAAA") == "PASS translation"
        assert g("BBBB") is None
        assert g("CCCC") is None
