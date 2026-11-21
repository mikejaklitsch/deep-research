import frida, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe")
sc = s.create_script(open(os.path.join(here, "probe2.js"), encoding="utf-8").read())
sc.on("message", lambda m, d: print("frida:", m, file=sys.stderr, flush=True))
sc.load()
print("attached", flush=True)
cmd = os.path.join(here, "cmd.txt")
while True:
    time.sleep(2)
    if os.path.exists(cmd):
        c = open(cmd).read().strip(); os.remove(cmd)
        out = os.path.join(here, c + ".json")
        json.dump(sc.exports_sync.dump(), open(out, "w"), indent=0)
        print("dumped", out, flush=True)
        if c.startswith("final"):
            break
s.detach()
