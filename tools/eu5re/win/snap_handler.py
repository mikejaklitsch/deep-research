"""run_hook.py handler for p_lsnap.js: the probe froze a worker thread just before it calls a converter lambda.
Run the real lambda in unicorn on the frozen game, keep every page it read, and return the case row.
The thread stays frozen until this returns, so the snapshot has no drift."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib  # noqa: E402
import live_emu  # noqa: E402
import replay  # noqa: E402

importlib.reload(live_emu)   # the runner keeps modules between probe loads; take the current code
importlib.reload(replay)
Live = live_emu.Live

LV = None


def handle(r):
    global LV
    if LV is None:
        LV = Live()
    x = LV.ctx(replay.overlays(r), r["tid"], record=True)
    try:
        kind, p, built = replay.run_truth(x, r)
    except Exception as e:
        return {"fn": r["fn"], "mode": r.get("mode"), "error": str(e)[:300]}
    r = dict(r)
    if r.get("mode") == "vcall":
        r.update(value=str(p[0]), base=hex(LV.base), teb=hex(LV.teb_of(r["tid"])), pages=replay.pack_pages(x.record))
        return r
    r.update(kind_in=kind, p_in=[str(v) for v in p], p_built=[str(v) for v in built],
             base=hex(LV.base), teb=hex(LV.teb_of(r["tid"])), pages=replay.pack_pages(x.record))
    return r
