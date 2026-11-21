const base = Process.getModuleByName('eu5.exe').base;
const inside = {}; const seen = {};
Interceptor.attach(base.add(0x7ee9cb0), {
  onEnter() { inside[Process.getCurrentThreadId()] = 1; },
  onLeave() { delete inside[Process.getCurrentThreadId()]; }
});
Interceptor.attach(base.add(0x3958370), {
  onEnter(args) { this.on = inside[Process.getCurrentThreadId()]; if (this.on) { this.m = args[0]; this.g = args[1]; } },
  onLeave(r) { if (!this.on) return; try {
    const pr = this.g.add(0x410).readS64().toString();
    const k = this.m.toString() + '|' + this.g.toString();
    if (!seen[k]) seen[k] = { market: this.m.sub(0xb0).toString(), good: this.g.toString(), prio: pr, entry: r.toString() };
  } catch (e) {} }
});
rpc.exports = {
  info() { return seen; },
  dump(prio) { const out = []; for (const k in seen) { const s = seen[k]; if (s.prio !== String(prio)) continue;
      const e = ptr(s.entry); const f = {}; for (let o = 0; o < 0x290; o += 8) f[o.toString(16)] = e.add(o).readS64().toString();
      out.push({ market: s.market, entry: s.entry, f: f }); } return out; }
};
