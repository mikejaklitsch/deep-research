import frida, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe")
sc = s.create_script(open(os.path.join(here, "probe3.js"), encoding="utf-8").read())
sc.on("message", lambda m, d: print("frida:", m, file=sys.stderr, flush=True))
sc.load(); print("attached", flush=True)
cmd = os.path.join(here, "cmd.txt")
while True:
    time.sleep(1)
    if os.path.exists(cmd):
        c = open(cmd).read().strip(); os.remove(cmd)
        if c in ("arm", "disarm"): print(getattr(sc.exports_sync, c)(), flush=True); continue
        json.dump(sc.exports_sync.dump(), open(os.path.join(here, c + ".json"), "w"))
        print("dumped", c, flush=True)
        if c.startswith("final"): break
s.detach()
