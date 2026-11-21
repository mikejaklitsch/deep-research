"""T11a: rekit.frida on a process this test starts (a Windows Python sleep loop), attached by the PID it reports.
Never attaches by name and never touches any other process. Skipped when Windows Python or frida is missing, or
with RK_SKIP_FRIDA=1."""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from rekit import frida as F

ROOT = Path(__file__).resolve().parent.parent

# Prints its own Windows PID, calls kernel32!Sleep in a loop, exits when stdin closes or after 120 s.
SLEEPER = ("import os,sys,threading,ctypes,time\n"
           "print(os.getpid(),flush=True)\n"
           "threading.Thread(target=lambda:(sys.stdin.read(),os._exit(0)),daemon=True).start()\n"
           "k=ctypes.windll.kernel32;t=time.time()\n"
           "while time.time()-t<120: k.Sleep(20)\n")

TRIVIAL = """send({hello: Process.id});
rpc.exports = { dump() { return {n: 1, pid: Process.id}; } };
"""


def _skip():
    if os.environ.get("RK_SKIP_FRIDA") == "1":
        print("skipped (RK_SKIP_FRIDA)")
        return True
    if not F.available():
        print("skipped (no Windows Python with frida)")
        return True
    return False


def _sleeper():
    p = subprocess.Popen([str(F.win_python()), "-c", SLEEPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         text=True)
    pid = int(p.stdout.readline())
    return p, pid


def _kill(p, pid):
    """End only the process this test started: close its stdin, then TerminateProcess on that exact PID."""
    try:
        p.stdin.close()
        p.wait(timeout=10)
    except Exception:
        subprocess.run(["/mnt/c/Windows/System32/taskkill.exe", "/PID", str(pid), "/F"], capture_output=True)
        p.kill()


def _wait_lines(f, n, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if f.exists():
            lines = [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]
            if len(lines) >= n:
                return lines
        time.sleep(0.1)
    raise AssertionError(f"{f}: fewer than {n} lines after {timeout}s")


def _run_dir():
    d = ROOT / "work" / "test-frida"
    d.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=d))


def test_attach_load_unload_stop():
    if _skip():
        return
    ctl = _run_dir()
    js = ctl / "trivial.js"
    js.write_text(TRIVIAL, encoding="utf-8")
    p, pid = _sleeper()
    h = None
    try:
        h = F.start(pid, js, out=ctl / "base.jsonl", ctl=ctl)
        assert F.status(h)["attach"] == {"pid": pid}
        rows = _wait_lines(ctl / "base.jsonl", 1)
        assert rows[0] == {"hello": pid}, rows
        assert h.rpc("dump") == {"n": 1, "pid": pid}
        h.rpc("dump", out=ctl / "dump.json")
        assert json.loads((ctl / "dump.json").read_text(encoding="utf-8"))["pid"] == pid
        assert F.status(h)["scripts"]["base"]["messages"] == 1
        assert F.unload(h) == ["base"]
        assert F.status(h)["scripts"] == {}
        st = F.stop(h)
        assert st["state"] == "stopped" and st["runner_alive"] is False, st
        assert p.poll() is None, "the target must survive detach"
    finally:
        if h and h.proc and h.proc.poll() is None:
            h.proc.kill()
        _kill(p, pid)


def test_templates_hook_and_cmodule():
    if _skip():
        return
    ctl = _run_dir()
    addr = F.export_addr("kernel32.dll", "Sleep")
    F.render("hook.js", out=ctl / "hook.js", ADDRESS=addr, NAME="Sleep", NARGS=1, BATCH=1)
    F.render("cmodule.js", out=ctl / "cm.js", ADDRESS=addr, C_BODY="")
    try:
        F.render("hook.js", ADDRESS=addr)
        raise AssertionError("unfilled placeholders must raise")
    except ValueError:
        pass
    p, pid = _sleeper()
    h = None
    try:
        h = F.start(pid, ctl=ctl)
        assert h.load(ctl / "hook.js", ctl / "hook.jsonl", id="js", rows=True) == "js"
        rows = _wait_lines(ctl / "hook.jsonl", 2)
        assert rows[0]["fn"] == "Sleep" and int(rows[0]["args"][0], 0) == 20, rows[0]
        (ctl / "bad.js").write_text("throw new Error('boom');", encoding="utf-8")
        try:
            h.load(ctl / "bad.js", ctl / "bad.jsonl", id="bad")
            raise AssertionError("a script that throws on load must fail the load")
        except RuntimeError as e:
            assert "boom" in str(e), e
        h.load(ctl / "cm.js", ctl / "cm.jsonl", id="cm")
        time.sleep(0.5)
        assert h.rpc("count", id="cm") > 0
        assert sorted(h.unload()) == ["cm", "js"]
        assert h.stop()["state"] == "stopped"
    finally:
        if h and h.proc and h.proc.poll() is None:
            h.proc.kill()
        _kill(p, pid)
