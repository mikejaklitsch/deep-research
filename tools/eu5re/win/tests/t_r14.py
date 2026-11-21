import sys, os, json, struct; sys.path.insert(0, os.path.dirname(__file__))
from live_emu import Live
lv = Live()
rows = [r for l in open(sys.argv[1]) for r in json.loads(l)["rows"] if "14" + r["fn"] == sys.argv[2]][:4]
for r in rows:
    r14 = int(r["r14"], 0); b = bytes.fromhex(r["r14b"]); c = struct.unpack("<q", b[:8])[0]
    live = lv.read(r14, 8); lc = struct.unpack("<q", live)[0] if live else None
    print("r14", hex(r14), "cap *r14", hex(c), "live *r14", hex(lc) if lc is not None else None,
          "byte+0x4f7c", lv.read(c + 0x4f7c, 1) if c else None, "rbp", r["rbp"], "p", r["p"][:2])
