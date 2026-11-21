const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const g = {}; const a2 = {};
Interceptor.attach(base.add(0x80b8e60), {
  onEnter(args) { let k = null; for (const o of [0x18,0x10,0x20,0x8,0x28,0x30]) { const t = str(args[1].add(o)); if (t && /^[a-z_]{2,40}$/.test(t)) { k = t + '@' + o.toString(16) + ' p410=' + args[1].add(0x410).readS64(); break; } } if (!k) k = 'none'; g[k] = (g[k] || 0) + 1; }
});
rpc.exports = { info() { return g; } };
