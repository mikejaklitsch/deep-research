import frida, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe")
sc = s.create_script(open(os.path.join(here, "probe4.js"), encoding="utf-8").read())
sc.on("message", lambda m, d: print("frida:", m, file=sys.stderr, flush=True))
sc.load(); print("attached", flush=True)
cmd = os.path.join(here, "cmd.txt")
while True:
    time.sleep(1)
    if os.path.exists(cmd):
        c = open(cmd).read().strip(); os.remove(cmd)
        a = c.split()
        if a[0] == "set": print(sc.exports_sync.set(int(a[1])), flush=True)
        elif a[0] == "start": print(sc.exports_sync.start(), flush=True)
        elif a[0] == "stop": json.dump(sc.exports_sync.stop(), open(os.path.join(here, a[1] + ".json"), "w")); print("saved", a[1], flush=True)
        elif a[0] == "final": break
s.detach()
