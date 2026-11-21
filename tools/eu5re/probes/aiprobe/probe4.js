const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
let prov = null, rec = null;
Interceptor.attach(base.add(0x4a186e0), {
  onEnter(args) { this.a = args[3]; },
  onLeave() { if (prov) return; try { const arr = this.a.readPointer(), n = this.a.add(0xc).readS32();
    for (let i = 0; i < n; i++) { const g = arr.add(16 * i).readPointer(); if (str(g.add(0x18)) === 'provisions') prov = g; } } catch (e) {} }
});
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { this.r = args[1]; this.k = rec ? str(args[4].add(0x18)) : null; try { this.l = args[3].add(0x20).readU32(); } catch (e) {} },
  onLeave() { if (!rec || !this.k) return; const id = this.k + '@' + this.l; const v = this.r.readS64().toNumber();
    (rec[id] || (rec[id] = [])).push(v); }
});
rpc.exports = {
  set(v) { if (!prov) return 'no provisions yet'; prov.add(0x410).writeS64(v); return 'set ' + prov.add(0x410).readS64(); },
  start() { rec = {}; return 'rec'; },
  stop() { const r = rec; rec = null; return r; }
};
