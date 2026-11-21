"""Frida from WSL: one Windows-side runner (runner.py) driven through a control directory.

    h = start("eu5-1.4.9", "probe.js")       # attach by the target's process name (real use only)
    h = start(pid, "probe.js", out="x.jsonl") # attach to one PID you started
    h.load("other.js", "other.jsonl"); h.rpc("dump", out="d.json"); status(h); unload(h); stop(h)

Each run gets a fresh control directory (mkdtemp) under work/<target>/frida/ (work/_pid/frida/ for a bare PID), on
the Windows disk so Windows Python polls it fast. Every path crossing to Windows goes through winpath(); the launcher
calls Windows Python directly ($RK_WIN_PYTHON, default /mnt/c/Python312/python.exe), so no caller sees cmd.exe or
wslpath. Templates in templates/ take {{NAME}} placeholders that render() fills.
"""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from .. import target as T

HERE = Path(__file__).resolve().parent
TEMPLATES = HERE / "templates"


def win_python():
    return Path(os.environ.get("RK_WIN_PYTHON", "/mnt/c/Python312/python.exe"))


def winpath(p):
    """A WSL path as a Windows path (C:\\... or \\\\wsl.localhost\\...)."""
    return subprocess.run(["wslpath", "-w", str(Path(p).resolve())], capture_output=True, text=True,
                          check=True).stdout.strip()


def available():
    """True when Windows Python with frida is installed."""
    py = win_python()
    if not py.exists():
        return False
    return subprocess.run([str(py), "-c", "import frida"], capture_output=True).returncode == 0


def render(template, out=None, **values):
    """Fill {{KEY}} placeholders in templates/<template> (or a path); every placeholder must be given."""
    src = (TEMPLATES / template if (TEMPLATES / template).exists() else Path(template)).read_text(encoding="utf-8")
    for k, v in values.items():
        src = src.replace("{{" + k + "}}", str(v))
    if "{{" in src:
        left = sorted({s.split("}}")[0] for s in src.split("{{")[1:]})
        raise ValueError(f"unfilled placeholders in {template}: {', '.join(left)}")
    if out:
        Path(out).write_text(src, encoding="utf-8")
    return src


def module_addr(module, rva):
    """JS expression for module base + rva (fill ADDRESS with this)."""
    return f'Process.getModuleByName("{module}").base.add({rva:#x})'


def export_addr(module, name):
    """JS expression for an exported function (fill ADDRESS with this)."""
    return f'Process.getModuleByName("{module}").getExportByName("{name}")'


class Handle:
    """One running runner. Rebuild one from its control directory with Handle(ctl)."""

    def __init__(self, ctl, proc=None):
        self.ctl, self.proc = Path(ctl), proc

    def __repr__(self):
        return f"Handle({str(self.ctl)!r})"

    def _status_file(self):
        f = self.ctl / "status.json"
        for _ in range(5):                 # the runner replaces it atomically; retry a racing read
            try:
                return json.loads(f.read_text(encoding="utf-8"))
            except (FileNotFoundError, json.JSONDecodeError, PermissionError):
                time.sleep(0.1)
        return None

    def wait_attached(self, timeout=30):
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = self._status_file()
            if st and st.get("state") in ("attached", "error", "stopped", "detached"):
                if st["state"] != "attached":
                    raise RuntimeError(f"runner {st['state']}: {st.get('error') or st.get('detached')}; "
                                       f"log {self.ctl / 'runner.log'}")
                return st
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"runner exited {self.proc.returncode}: {self.log()[-2000:]}")
            time.sleep(0.2)
        raise RuntimeError(f"runner did not attach in {timeout}s; log {self.ctl / 'runner.log'}")

    def log(self):
        f = self.ctl / "runner.log"
        return f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""

    def send(self, op, timeout=30, **kw):
        cid = f"{time.time_ns()}"
        tmp = self.ctl / f"tmp-{cid}"
        tmp.write_text(json.dumps({"op": op, **kw}), encoding="utf-8")
        os.replace(tmp, self.ctl / f"cmd-{cid}.json")
        rep = self.ctl / f"reply-{cid}.json"
        t0 = time.time()
        while time.time() - t0 < timeout:
            if rep.exists():
                r = json.loads(rep.read_text(encoding="utf-8"))
                if not r.pop("ok"):
                    raise RuntimeError(r["error"])
                return r
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"runner exited {self.proc.returncode}: {self.log()[-2000:]}")
            time.sleep(0.1)
        raise RuntimeError(f"no reply to {op} in {timeout}s; log {self.ctl / 'runner.log'}")

    def load(self, js, out, handler=None, id=None, rows=False):
        kw = {"js": winpath(js), "out": winpath(out), "rows": rows}
        if handler:
            kw["handler"] = winpath(handler)
        if id:
            kw["id"] = id
        return self.send("load", **kw)["id"]

    def unload(self, id=None):
        return self.send("unload", **({"id": id} if id else {}))["unloaded"]

    def rpc(self, name, *args, id="base", out=None):
        r = self.send("rpc", name=name, args=list(args), id=id, **({"out": winpath(out)} if out else {}))
        return r.get("result", out)

    def status(self):
        alive = self.proc.poll() is None if self.proc else None
        st = self._status_file() or {"state": "unknown"}
        if alive is not None:
            st["runner_alive"] = alive
        return st

    def stop(self, timeout=30):
        st = self.status()
        if st.get("state") in ("stopped", "error"):
            return st
        self.send("stop", timeout=timeout)
        if self.proc:
            self.proc.wait(timeout=timeout)
        return self.status()


def start(what, script=None, out=None, rows=False, ctl=None, timeout=30):
    """Start a runner. what is a PID (int) or a target (name or Target; attaches by its process name).
    script loads as id 'base' writing JSON lines to out (default <ctl>/base.jsonl). Returns a Handle once attached."""
    if isinstance(what, int):
        args, parent = ["--pid", str(what)], T.ROOT / "work" / "_pid" / "frida"
    else:
        t = what if isinstance(what, T.Target) else T.load(what)
        if not t.process:
            raise ValueError(f"target {t.name} has no process name")
        args, parent = ["--name", t.process], t.work_dir() / "frida"
    if ctl is None:
        parent.mkdir(parents=True, exist_ok=True)
        ctl = tempfile.mkdtemp(prefix="run-", dir=parent)
    ctl = Path(ctl)
    if script:
        args += ["--base", winpath(script), "--out", winpath(out or ctl / "base.jsonl")]
        if rows:
            args.append("--rows")
    log = open(ctl / "runner.log", "ab")
    proc = subprocess.Popen([str(win_python()), "-u", winpath(HERE / "runner.py"), winpath(ctl), *args],
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    log.close()
    h = Handle(ctl, proc)
    h.wait_attached(timeout)
    return h


def status(h):
    return h.status()


def unload(h, id=None):
    return h.unload(id)


def stop(h):
    return h.stop()


def latest(t):
    """The newest control directory for a target."""
    runs = sorted((t.work_dir() / "frida").glob("run-*"), key=lambda p: p.stat().st_mtime)
    if not runs:
        raise FileNotFoundError(f"no frida runs under {t.work_dir() / 'frida'}")
    return runs[-1]


def add_cli(sub):
    p = sub.add_parser("frida", help="attach Frida to the target's process (Windows Python runner)").add_subparsers(
        dest="cmd", required=True)

    def ctl_of(a):
        return Handle(a.ctl) if a.ctl else Handle(latest(T.load(a.target)))

    def run(a):
        h = start(a.target or T.load(None).name, a.script, out=a.out, rows=a.rows)
        print(h.ctl)
    c = p.add_parser("run", help="attach to -t TARGET's process, load SCRIPT; prints the control directory")
    c.add_argument("script", nargs="?")
    c.add_argument("--out", help="JSONL for the script's send() payloads (default <ctl>/base.jsonl)")
    c.add_argument("--rows", action="store_true", help="write each payload['rows'] element as its own line")
    c.set_defaults(func=run)

    def st(a):
        print(json.dumps(ctl_of(a).status(), indent=1))
    c = p.add_parser("status", help="runner status (latest run of -t TARGET, or --ctl DIR)")
    c.add_argument("--ctl")
    c.set_defaults(func=st)

    def ul(a):
        print(" ".join(ctl_of(a).unload(a.id)) or "nothing loaded")
    c = p.add_parser("unload", help="unload one script (--id) or all")
    c.add_argument("--ctl")
    c.add_argument("--id")
    c.set_defaults(func=ul)

    def sp(a):
        print(ctl_of(a).stop().get("state"))
    c = p.add_parser("stop", help="unload everything, detach and end the runner")
    c.add_argument("--ctl")
    c.set_defaults(func=sp)
