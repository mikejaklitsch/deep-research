"""
Attach scorer_hook.js to the running eu5.exe and stream every scored building candidate to a JSONL file.

Runs under Windows Python with frida (pip install frida). One attach per game session: a second attach
and detach after a capture killed the game in 1.3.11.

Control: the runner polls a command file next to the output.
  <out>.cmd containing "stop"   stops the capture, flushes and detaches
  <out>.cmd containing "pause"  stops capturing but stays attached
  <out>.cmd containing "start"  captures again
  <out>.cmd containing "load <path.js>|<out.jsonl>"  loads a probe script into the same session; its send()
                                 payloads go to that output file
  <out>.cmd containing "load <path.js>|<out.jsonl>|<handler.py>"  the same, and a payload {"freeze": row} is passed
                                 to handler.handle(row) while the probe's thread waits; then the runner posts
                                 "go<tid>" to release it. A payload {"check": {"seq"...}} completes the row with
                                 that seq; the completed row goes to the output file.
The runner deletes the command file after it reads it.

Usage: python run_hook.py OUT.jsonl [--dump-args N] [--no-capture]
"""

import argparse
import importlib.util
import json
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--dump-args", type=int, default=0, help="log raw arguments of the first N calls")
    ap.add_argument("--no-capture", action="store_true", help="attach without capturing (for probes); 'start' begins")
    a = ap.parse_args()

    session = frida.attach("eu5.exe")
    with open(os.path.join(HERE, "scorer_hook.js"), encoding="utf-8") as fh:
        script = session.create_script(fh.read())
    out = open(a.out, "a", encoding="utf-8")
    count = [0]

    def on_message(msg, data):
        if msg["type"] == "send":
            for r in msg["payload"]["rows"]:
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
                count[0] += 1
            out.flush()
        else:
            print("frida:", msg, file=sys.stderr, flush=True)

    script.on("message", on_message)
    script.load()
    if not a.no_capture:
        print(script.exports_sync.start(a.dump_args), flush=True)
    else:
        print("attached (capture off)", flush=True)
    cmd = a.out + ".cmd"
    probes = []
    try:
        while True:
            time.sleep(1)
            if not os.path.exists(cmd):
                continue
            with open(cmd, encoding="utf-8") as fh:
                c = fh.read().strip()
            os.remove(cmd)
            if c == "stop":
                break
            if c.startswith("load "):
                try:
                    js, pout, *hpath = [t.strip() for t in c[5:].split("|")]
                    with open(js, encoding="utf-8") as fh:
                        probe = session.create_script(fh.read())
                    pfh = open(pout, "a", encoding="utf-8")
                    handler = None
                    if hpath:
                        spec = importlib.util.spec_from_file_location("probe_handler", hpath[0])
                        handler = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(handler)
                    pending = {}

                    def on_probe(msg, data, pfh=pfh, handler=handler, pending=pending, box=[None]):
                        if msg["type"] != "send":
                            print("probe:", msg, file=sys.stderr, flush=True)
                            return
                        pl = msg["payload"]
                        if handler and "freeze" in pl:
                            row = pl["freeze"]
                            try:
                                pending[row["seq"]] = handler.handle(row)
                            except Exception as e:
                                print("handler:", e, file=sys.stderr, flush=True)
                            finally:
                                box[0].post({"type": "go%s" % row["tid"]})
                            return
                        if handler and "check" in pl:
                            row = pending.pop(pl["check"]["seq"], None)
                            if row is not None:
                                row["kind"], row["p"] = pl["check"]["kind"], pl["check"]["p"]
                                pfh.write(json.dumps({"rows": [row]}) + "\n")
                                pfh.flush()
                            return
                        pfh.write(json.dumps(pl, ensure_ascii=False) + "\n")
                        pfh.flush()

                    on_probe.__defaults__[-1][0] = probe
                    probe.on("message", on_probe)
                    probe.load()
                    probes.append(probe)
                    print("loaded", js, flush=True)
                except Exception as e:
                    print("load failed:", e, flush=True)
                continue
            if c == "unload":
                for probe in probes:
                    probe.unload()
                print("unloaded", len(probes), "probes", flush=True)
                probes = []
                continue
            if c == "pause":
                print("paused at", script.exports_sync.stop(), "rows", flush=True)
            elif c == "start":
                print(script.exports_sync.start(0), flush=True)
    finally:
        print("total", script.exports_sync.stop(), "written", count[0], flush=True)
        time.sleep(1)
        out.close()
        session.detach()


if __name__ == "__main__":
    main()
