"""T7c: rekit.known_hook, the known guard made target-generic. Ported from ~/ntw-ai-bridge/tools/test_ntw_known.py
(9 old cases) and run against the frozen T7a fixtures (tests/golden/fixtures/t7a, see tests/test_nav.py).

Old cases that named addresses or notes the fixtures do not hold were moved to fixture addresses with the same shape:
6b8aa0 -> 7ee750 (combat-re.md), 6497d0 / 52edb0 -> 64f790 (todo.md, labels), 5b7b20 refusal clip -> 6e8720 (status
row), "refusal window edge" -> "volley fire", tree 52edb0 -> tree 64f790. The scout_wave cases ported at the level of
`nav wave-known` (the guard); the shell script's launch and NTW_KNOWN_ACK path is not in rekit and is not ported.
"""
import dataclasses
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from local_data import need
from rekit import known_hook as H, nav, target as T

ROOT = Path(__file__).resolve().parent.parent
FX = Path(__file__).parent / "golden/fixtures/t7a"


def _ntw(labels=None):
    # the same fixture target tests/test_nav.py builds
    t = T.load("ntw-1.3.0")
    r = FX / "root"
    data = dict(t.data, functions=str(r / "re/coverage/functions.txt"), labels=str(labels or r / "re/labels.tsv"),
                kernels_status=str(r / "kernels/status.tsv"), notes=[str(FX / "notes")], root=str(r),
                mention_files=[], coverage_runs=str(r / "runs/cov*_cov.txt"), cards=str(r / "fastsim/cards/*.md"),
                labs=str(FX / "labs"), kernels_src=str(r / "kernels/rs/src/k"))
    data.pop("symbols", None)
    return dataclasses.replace(t, data=data, ghidra=dict(t.ghidra, out=str(FX / "out"), typed_out=str(FX / "out_typed")))


def _toml_dir():
    """A targets dir holding the fixture NTW target as a file, for the subprocess (stdin JSON) runs."""
    need(FX)
    d = tempfile.mkdtemp(prefix="rk-t7c.")
    q = lambda p: '"' + str(p) + '"'
    r = FX / "root"
    open(os.path.join(d, "ntw-1.3.0.toml"), "w").write(f"""name = "ntw-1.3.0"
game = "ntw"
exe = {q(FX / "missing.exe")}
module_size = 0x14eb000
[ghidra]
out = {q(FX / "out")}
typed_out = {q(FX / "out_typed")}
[data]
functions = {q(r / "re/coverage/functions.txt")}
labels = {q(r / "re/labels.tsv")}
kernels_status = {q(r / "kernels/status.tsv")}
notes = [{q(FX / "notes")}]
root = {q(r)}
mention_files = []
mention_skip = ["ntw_nav.py", "CLAUDE.md"]
coverage_runs = {q(r / "runs/cov*_cov.txt")}
cards = {q(r / "fastsim/cards/*.md")}
labs = {q(FX / "labs")}
kernels_src = {q(r / "kernels/rs/src/k")}
notes_order = ["combat-re", "todo"]
addr_range = [0x401000, 0x1400000]
lib_ranges = [[0xfe0000, 0x1010000], [0x1200000, 0xffffffff]]
""")
    return d


def _run_hook(inp, targets_dir, raw=None):
    env = {**os.environ, "RK_TARGETS_DIR": targets_dir}
    return subprocess.run([sys.executable, "-m", "rekit.known_hook"], cwd=ROOT, env=env,
                          input=raw if raw is not None else json.dumps(inp), capture_output=True, text=True)


def _scratch(name):
    return os.path.join(tempfile.mkdtemp(prefix="rk-t7c."), name)


def _known(ix, a):
    return "\n".join(f"{l}:{n}: {t}" for l, n, t in nav.known(ix, a))


def _run(argv):
    return nav.run(_ntw(), argv)


def test_lookup_finds_known_addresses():
    ix = nav.Index(_ntw())
    k = _known(ix, 0x7ee750)                                 # old 6b8aa0 -> combat-re.md:165
    assert "combat-re.md:441:" in k
    k = _known(ix, 0x64f790)                                 # old 6497d0 -> melee-re.md:29
    assert "todo.md:273:" in k and "re/labels.tsv:905:" in k
    assert nav.addrs_in(ix, "FUN_0064f790") == [0x64f790]    # old FUN_0052edb0 -> melee-re.md
    assert "todo.md:273:" in _known(ix, 0x64f790)
    k = _known(ix, 0x6e8720)                                 # old 0x5b7b20 refusal clip -> two sources
    assert "kernels/status.tsv:2:" in k


def test_lookup_by_words_reads_notes_and_todo():
    k = nav.known(nav.Index(_ntw()), "volley fire")          # old "refusal window edge"
    assert any(l == "combat-re.md" for l, _, _ in k) and any(l == "todo.md" for l, _, _ in k)


def test_card_and_show_print_the_known_block_first():
    for cmd in ("card", "show"):
        out = _run([cmd, "64f790"])[0]
        assert out.startswith("== KNOWN 64f790") and "todo.md:273:" in out.split("\n== 0064f790")[0]


def test_wave_known_refuses_known_addresses():
    # old: scout_wave.sh exits 3 and launches nothing; the guard part is wave-known's exit code and ALREADY WRITTEN line
    tasks, out = _scratch("t.txt"), _scratch("out.txt")
    open(tasks, "w").write("Follow the brief. Task: 64f790 1\n")
    text, code = nav.run(_ntw(), ["wave-known", tasks, out])
    assert code == 3 and text.startswith("== KNOWN 64f790") and "todo.md:273:" in text
    assert open(out).read().splitlines()[0].startswith("Follow the brief. Task: 64f790 1  ALREADY WRITTEN about 64f790")


def test_wave_known_launches_unknown_addresses():
    tasks, out = _scratch("t.txt"), _scratch("out.txt")
    open(tasks, "w").write("Task: FUN_00fffff0 1\n")
    text, code = nav.run(_ntw(), ["wave-known", tasks, out])
    assert code == 0 and text == "" and "ALREADY" not in open(out).read()


def test_hook_shows_each_address_once_per_session():
    d = _toml_dir()
    try:
        sid = "test-" + uuid.uuid4().hex
        inp = {"session_id": sid, "cwd": "/mnt/d/ntw-train", "tool_name": "Bash",
               "tool_input": {"command": "grep FUN_0064f790 x"}}
        r = _run_hook(inp, d)
        out = json.loads(r.stdout)["hookSpecificOutput"]
        assert r.returncode == 0 and out["hookEventName"] == "PreToolUse" and "todo.md:273:" in out["additionalContext"]
        assert out["additionalContext"].startswith("ntw-known (already written; quote it, decode only what is missing):\n== KNOWN 64f790")
        r = _run_hook(inp, d)
        assert r.returncode == 0 and r.stdout == ""
    finally:
        shutil.rmtree(d, ignore_errors=True)
        try:
            os.remove(f"{H.SHM}/{sid}")
        except OSError:
            pass


def test_hook_bare_hex_needs_ntw_context():
    d = _toml_dir()
    try:
        sid = "test-" + uuid.uuid4().hex
        base = {"session_id": sid, "cwd": "/home/x", "tool_name": "Bash"}
        assert _run_hook({**base, "tool_input": {"command": "echo 64f790 0x6e8720"}}, d).stdout == ""
        r = _run_hook({**base, "tool_input": {"command": "rk nav tree 64f790"}}, d)   # old: ~/tools/ntw-nav tree 52edb0
        assert "todo.md:273:" in json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    finally:
        shutil.rmtree(d, ignore_errors=True)
        try:
            os.remove(f"{H.SHM}/{sid}")
        except OSError:
            pass


def test_hook_is_a_noop_outside_ntw():
    d = _toml_dir()
    try:
        for inp in ({"session_id": "t", "cwd": "/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod",
                     "tool_name": "Bash", "tool_input": {"command": "grep FUN_0064f790"}},
                    {"session_id": "t", "cwd": "/x", "tool_name": "Edit",
                     "tool_input": {"file_path": "/x/a.txt", "old_string": "a", "new_string": "b"}},
                    {"session_id": "t", "cwd": "/x", "tool_name": "Bash", "tool_input": {"command": "printf '%06x' 1234567"}}):
            r = _run_hook(inp, d)
            assert r.returncode == 0 and r.stdout == ""
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_hook_never_blocks_on_bad_input():
    d = _toml_dir()
    try:
        r = _run_hook(None, d, raw="not json FUN_0064f790")
        assert r.returncode == 0 and r.stdout == ""
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_context_is_pure_and_shares_the_seen_set():
    t = [_ntw()]
    text = json.dumps({"command": "grep FUN_0064f790"})
    c = H.context(text, t)
    assert c.startswith("ntw-known (already written") and "todo.md:273:" in c
    seen = set()
    assert H.context(text, t, seen) == c and "64f790" in seen
    assert H.context(text, t, seen) == ""
    assert H.context(json.dumps({"command": "rk nav card 64f790"}), t) == ""   # card / show print it themselves


def test_eu5_address_goes_through_the_same_index():
    eu5 = T.load("eu5-1.4.9")
    if not eu5.exe.exists():
        return
    ix = nav.Index(eu5)
    assert nav.addrs_in(ix, "FUN_147ec6750 and 0x147ec6750") == [0x147ec6750]
    assert H.found("FUN_147ec6750", [eu5])[0][1] == ix.func(0x147ec6750)
