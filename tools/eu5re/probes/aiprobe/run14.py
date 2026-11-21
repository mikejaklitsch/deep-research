import frida, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe")
sc = s.create_script(open(os.path.join(here, "probe14.js"), encoding="utf-8").read())
sc.on("message", lambda m, d: print("frida:", m, file=sys.stderr, flush=True))
sc.load(); print("attached", flush=True)
cmd = os.path.join(here, "cmd.txt")
while True:
    time.sleep(1)
    if os.path.exists(cmd):
        c = open(cmd).read().strip(); os.remove(cmd); a = c.split()
        if a[0] == "final": break
        if a[0] in ("reset","settools"): print(getattr(sc.exports_sync,a[0])(*[int(x) for x in a[1:]]), flush=True); continue
        if a[0] == "dump": json.dump(sc.exports_sync.dump(int(a[1])), open(os.path.join(here, a[2] + ".json"), "w")); print("dumped", a[2], flush=True); continue
        json.dump(sc.exports_sync.info(), open(os.path.join(here, c + ".json"), "w")); print("info", c, flush=True)
s.detach()
