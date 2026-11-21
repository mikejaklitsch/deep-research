// Per-slot profit and margin for every scored candidate, plus readers of goods +0x410.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) {
  try { const t = p.add(15).readU8();
    if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
    return p.readUtf8String(t & 0x0f); } catch (e) { return null; }
}
const keyOff = {};
function key(o) {
  for (const off of [0x18, 0x10, 0x20, 0x8, 0x28, 0x30, 0x38, 0x40, 0x0]) {
    const s = str(o.add(off));
    if (s && /^[A-Za-z_][A-Za-z0-9_]{2,60}$/.test(s)) { keyOff[off] = (keyOff[off] || 0) + 1; return s; }
  }
  return null;
}
const ctx = {}; const out = []; let lumber = null;
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { const k = str(args[4].add(0x18)); this.c = ctx[this.threadId] = k ? { key: k, d94: args[4].add(0xd94).readU8(), lists: [], done: false, cur: null } : null; },
  onLeave() { const c = this.c; delete ctx[this.threadId]; if (c && c.lists.length && out.length < 400000) out.push([c.key, c.d94, c.lists]); }
});
Interceptor.attach(base.add(0x4a13150), {
  onEnter() { const c = ctx[this.threadId]; this.c = c; if (c && !c.done) c.inLists = true; },
  onLeave() { const c = this.c; if (c) { c.inLists = false; c.done = true; } }
});
Interceptor.attach(base.add(0x2865cd0), {
  onEnter(args) { const c = ctx[this.threadId]; this.c = (c && c.inLists) ? c : null; if (this.c) { this.c.cur = []; this.pp = args[3]; this.mp = args[4]; } },
  onLeave() { const c = this.c; if (!c) return; let p = null, m = null;
    try { p = this.pp.readS64().toNumber(); } catch (e) {} try { m = this.mp.readS64().toNumber(); } catch (e) {}
    c.lists.push({ p: p, m: m, meth: c.cur }); c.cur = null; }
});
Interceptor.attach(base.add(0x2434200), {
  onEnter(args) { const c = ctx[this.threadId]; this.c = (c && c.cur) ? c : null; if (this.c) { this.o = args[0]; this.mp = args[8]; this.k = key(args[6]); } },
  onLeave() { const c = this.c; if (!c || !c.cur) return; let p = null, m = null;
    try { p = this.o.readS64().toNumber(); } catch (e) {} try { if (!this.mp.isNull()) m = this.mp.readS64().toNumber(); } catch (e) {}
    c.cur.push([this.k, p, m]); }
});
Interceptor.attach(base.add(0x4a186e0), {
  onEnter(args) { this.a = args[3]; },
  onLeave() { if (lumber) return; try { const arr = this.a.readPointer(), n = this.a.add(0xc).readS32();
    for (let i = 0; i < n; i++) { const g = arr.add(16 * i).readPointer(); if (str(g.add(0x18)) === 'lumber') lumber = g; } } catch (e) {} }
});
const pcs = {}; let armed = false;
Process.setExceptionHandler(d => {
  if (!armed) return false;
  if (d.type === 'single-step' || d.type === 'breakpoint') { const r = d.context.pc.sub(base).toString(16); pcs[r] = (pcs[r] || 0) + 1; return true; }
  return false;
});
rpc.exports = {
  dump() { return { keyOff: keyOff, rows: out.length, out: out, pcs: pcs, lumber: lumber ? lumber.toString() : null }; },
  arm() { if (!lumber) return 'no lumber'; armed = true; let n = 0;
    for (const t of Process.enumerateThreads()) { try { t.setHardwareWatchpoint(0, lumber.add(0x410), 8, 'r'); n++; } catch (e) {} } return 'armed ' + n; },
  disarm() { let n = 0; for (const t of Process.enumerateThreads()) { try { t.unsetHardwareWatchpoint(0); n++; } catch (e) {} } return 'disarmed ' + n; }
};
