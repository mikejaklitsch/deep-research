import sys, os, json; sys.path.insert(0, os.path.dirname(__file__))
from live_emu import Live
import replay
lv = Live()
rows = [r for l in open(sys.argv[1]) for r in json.loads(l)["rows"] if "14" + r["fn"] == sys.argv[2]][:3]
for r in rows:
    for tid in (r["tid"], None):
        r2 = dict(r); r2["tid"] = tid
        k, p, b = replay.truth(lv, r2)
        print("tid", tid, "in", p[:4], "cap", r["p"][:4])
