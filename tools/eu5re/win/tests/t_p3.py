import sys, os, json; sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "kernels"))
from live_emu import Live
import replay
lv = Live()
rows = [r for l in open(sys.argv[1]) for r in json.loads(l)["rows"] if "14" + r["fn"] == "148227680"]
for r in rows:
    x = lv.ctx(replay.overlays(r), r["tid"]); a = replay.Args(x, r)
    d = x.d(a.param4 + 8); base = x.q(x.g(0x14fb1f2b0)); obj = x.q(x.q(base + 0x150) + 8 * d)
    buf = x.alloc(0x200); x.call(0x143108480, obj, buf, 0)
    print("id", d, "max", x.q(buf), "cur", x.q(obj + 8 * 0x1a2), "gap", x.q(buf) - x.q(obj + 8 * 0x1a2), "cap p3 1e5~", int(r["p"][3]) * 100000 >> 30)
