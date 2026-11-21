const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const cur = {}; const rec = {};
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { this.r = args[1]; this.c = { k: str(args[4].add(0x18)), t: 0, acc: null }; cur[this.threadId] = this.c; },
  onLeave() { delete cur[this.threadId]; const c = this.c; if (!c.k) return; let u = null;
    try { u = this.r.readS64().toString(); } catch (e) {}
    const s = rec[c.k] || (rec[c.k] = []); if (s.length < 300) s.push([u, c.t.toString(), c.acc ? c.acc.toString() : null, c.g || null]); }
});
Interceptor.attach(base.add(0x7ed4a70), {
  onEnter(args) { this.c = cur[this.threadId]; this.p = args[1]; try { this.b = args[1].readS64();
      const l = args[5]; const arr = l.readPointer(), n = l.add(0xc).readS32(); const g = [];
      for (let i = 0; i < n && i < 30; i++) { const gp = arr.add(16 * i).readPointer(); g.push([str(gp.add(0x18)), arr.add(16 * i + 8).readS64().toString(), gp.add(0x410).readS64().toString()]); }
      this.g = g; } catch (e) { this.c = null; } },
  onLeave() { if (!this.c) return; try { const a = this.p.readS64(); const dt = a.sub(this.b).toNumber(); this.c.t += dt; this.c.acc = a; if (dt !== 0) this.c.g = this.g; } catch (e) {} }
});
rpc.exports = { info() { return rec; } };
