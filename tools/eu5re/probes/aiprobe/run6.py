import frida, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe")
sc = s.create_script(open(os.path.join(here, sys.argv[1]), encoding="utf-8").read())
sc.on("message", lambda m, d: print("frida:", m, file=sys.stderr, flush=True))
sc.load(); print("attached", flush=True)
cmd = os.path.join(here, "cmd.txt")
while True:
    time.sleep(1)
    if os.path.exists(cmd):
        c = open(cmd).read().strip(); os.remove(cmd); a = c.split()
        if a[0] == "final": break
        if a[0] == "call": print(json.dumps(getattr(sc.exports_sync, a[1])(*[int(x) if x.lstrip('-').isdigit() else x for x in a[2:]]))[:300], flush=True); continue
        json.dump(sc.exports_sync.info(), open(os.path.join(here, c + ".json"), "w")); print("dumped", c, flush=True)
s.detach()
