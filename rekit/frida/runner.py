"""Windows-side Frida runner. Runs under Windows Python with frida installed; imports nothing from rekit.

    python runner.py CTL_DIR (--pid N | --name PROCESS) [--base JS --out OUT.jsonl] [--rows]

One session per run: attach once, load and unload scripts in that session, detach on stop (a second attach and
detach after a capture killed eu5 1.3.11). The WSL side (rekit.frida) drives it through files in CTL_DIR:

    cmd-<id>.json    a command; the runner reads it, deletes it and writes reply-<id>.json
    status.json      rewritten after every command and every few seconds
    runner.log       this process's stdout and stderr (the launcher redirects them)

Commands ({"op": ...}):
    load    {"js", "out", "handler"?, "id"?, "rows"?}  load a script; each send() payload is one JSON line in out.
            rows=true writes each element of payload["rows"] as its own line (scorer_hook style). With a handler
            (a .py with handle(row)), a payload {"freeze": row} calls handle(row) while the probe's thread waits,
            then posts "go<tid>"; {"check": {"seq", "kind", "p"}} completes that row and writes {"rows": [row]}.
    unload  {"id"?}                    unload one script, or every script when id is missing
    rpc     {"name", "args"?, "id"?, "out"?}  call an rpc export (script id default "base"); with out, the result is
            written there as JSON and the reply carries only the path
    status  {}
    stop    {}                         unload everything, detach, exit
"""
import argparse
import importlib.util
import json
import os
import sys
import threading
import time

import frida

LOCK = threading.Lock()


class Runner:
    def __init__(self, ctl, session, attach_desc):
        self.ctl, self.session, self.attach_desc = ctl, session, attach_desc
        self.scripts = {}                 # id -> dict(script, js, out, fh, messages, errors)
        self.state = "attached"
        self.detached = None
        session.on("detached", self._on_detached)

    def _on_detached(self, reason, crash=None):
        self.detached = str(reason)
        self.state = "detached"
        print("detached:", reason, flush=True)

    def write_status(self):
        st = {"state": self.state, "attach": self.attach_desc, "runner_pid": os.getpid(), "time": time.time(),
              "detached": self.detached,
              "scripts": {k: {"js": v["js"], "out": v["out"], "messages": v["messages"], "errors": v["errors"]}
                          for k, v in self.scripts.items()}}
        _atomic(os.path.join(self.ctl, "status.json"), st)
        return st

    def load(self, js, out, handler=None, sid=None, rows=False):
        sid = sid or f"s{len(self.scripts) + 1}"
        if sid in self.scripts:
            raise ValueError(f"script id {sid!r} already loaded")
        with open(js, encoding="utf-8") as fh:
            script = self.session.create_script(fh.read())
        rec = {"script": script, "js": js, "out": out, "fh": open(out, "a", encoding="utf-8"), "messages": 0,
               "errors": 0}
        hmod = None
        if handler:
            spec = importlib.util.spec_from_file_location("probe_handler", handler)
            hmod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(hmod)
        pending = {}

        def write(obj):
            rec["fh"].write(json.dumps(obj, ensure_ascii=False) + "\n")

        def on_message(msg, data):
            with LOCK:
                if msg["type"] != "send":
                    rec["errors"] += 1
                    rec["last_error"] = msg.get("description", str(msg))
                    print(f"{sid}:", msg, file=sys.stderr, flush=True)
                    return
                rec["messages"] += 1
                pl = msg["payload"]
                if hmod and isinstance(pl, dict) and "freeze" in pl:
                    row = pl["freeze"]
                    try:
                        pending[row["seq"]] = hmod.handle(row)
                    except Exception as e:
                        print("handler:", e, file=sys.stderr, flush=True)
                    finally:
                        script.post({"type": "go%s" % row["tid"]})
                    return
                if hmod and isinstance(pl, dict) and "check" in pl:
                    row = pending.pop(pl["check"]["seq"], None)
                    if row is not None:
                        row["kind"], row["p"] = pl["check"]["kind"], pl["check"]["p"]
                        write({"rows": [row]})
                        rec["fh"].flush()
                    return
                if rows and isinstance(pl, dict) and isinstance(pl.get("rows"), list):
                    for r in pl["rows"]:
                        write(r)
                else:
                    write(pl)
                rec["fh"].flush()

        script.on("message", on_message)
        script.load()
        time.sleep(0.2)                   # errors thrown while the script body runs arrive just after load()
        if rec.get("last_error"):
            script.unload()
            rec["fh"].close()
            raise RuntimeError(f"{js}: {rec['last_error']}")
        self.scripts[sid] = rec
        print("loaded", sid, js, flush=True)
        return {"id": sid}

    def unload(self, sid=None):
        ids = [sid] if sid else list(self.scripts)
        for k in ids:
            rec = self.scripts.pop(k)
            try:
                rec["script"].unload()
            except frida.InvalidOperationError:
                pass                      # already gone with the session
            with LOCK:
                rec["fh"].close()
            print("unloaded", k, flush=True)
        return {"unloaded": ids}

    def rpc(self, name, args=(), sid="base", out=None):
        fn = getattr(self.scripts[sid]["script"].exports_sync, name)
        res = fn(*args)
        if out:
            with open(out, "w", encoding="utf-8") as fh:
                json.dump(res, fh, ensure_ascii=False)
            return {"out": out}
        return {"result": res}

    def handle(self, c):
        op = c.get("op")
        if op == "load":
            return self.load(c["js"], c["out"], c.get("handler"), c.get("id"), c.get("rows", False))
        if op == "unload":
            return self.unload(c.get("id"))
        if op == "rpc":
            return self.rpc(c["name"], c.get("args", []), c.get("id", "base"), c.get("out"))
        if op == "status":
            return self.write_status()
        if op == "stop":
            return {"stopping": True}
        raise ValueError(f"unknown op {op!r}")

    def loop(self, poll):
        last = 0.0
        while True:
            time.sleep(poll)
            for f in sorted(os.listdir(self.ctl)):
                if not (f.startswith("cmd-") and f.endswith(".json")):
                    continue
                p = os.path.join(self.ctl, f)
                with open(p, encoding="utf-8") as fh:
                    c = json.load(fh)
                os.remove(p)
                try:
                    rep = {"ok": True, **self.handle(c)}
                except Exception as e:
                    rep = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                _atomic(os.path.join(self.ctl, "reply-" + f[4:]), rep)
                self.write_status()
                if c.get("op") == "stop":
                    return
            if time.time() - last > 2:
                self.write_status()
                last = time.time()

    def close(self):
        if self.scripts:
            self.unload()
        if self.state == "attached":
            try:
                self.session.detach()
            except frida.InvalidOperationError:
                pass
        self.state = "stopped"
        self.write_status()
        print("stopped", flush=True)


def _atomic(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ctl")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--pid", type=int)
    g.add_argument("--name", help="process name (real use: the target's process)")
    ap.add_argument("--base", help="base script loaded first as id 'base'")
    ap.add_argument("--out", help="output JSONL for the base script")
    ap.add_argument("--rows", action="store_true", help="base payload {'rows': [...]} writes one line per row")
    ap.add_argument("--poll", type=float, default=0.2)
    a = ap.parse_args()
    desc = {"pid": a.pid} if a.pid else {"name": a.name}
    try:
        session = frida.attach(a.pid if a.pid else a.name)
    except Exception as e:
        _atomic(os.path.join(a.ctl, "status.json"), {"state": "error", "attach": desc, "error": str(e),
                                                     "runner_pid": os.getpid(), "time": time.time()})
        print("attach failed:", e, flush=True)
        sys.exit(1)
    r = Runner(a.ctl, session, desc)
    try:
        if a.base:
            r.load(a.base, a.out or os.path.join(a.ctl, "base.jsonl"), sid="base", rows=a.rows)
        r.write_status()
        print("attached", desc, flush=True)
        r.loop(a.poll)
    finally:
        r.close()


if __name__ == "__main__":
    main()
