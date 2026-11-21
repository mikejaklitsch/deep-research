import sys, os, json; sys.path.insert(0, os.path.dirname(__file__))
from live_emu import Live
import replay
lv = Live()
rows = [r for l in open(sys.argv[1]) for r in json.loads(l)["rows"]]
for fn in sys.argv[2].split(","):
    n = 0
    for r in rows:
        if "14" + r["fn"] != fn: continue
        k, p, built = replay.truth(lv, r)
        print(fn, "in", p[:4], "built", built[:4], "cap", [int(v, 0) for v in r["p"][:4]], "obj", r["obj"], "tid", r["tid"])
        n += 1
        if n >= 4: break
