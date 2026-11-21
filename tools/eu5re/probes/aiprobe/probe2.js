// Records the candidate object (scorer argument 6) and the bool its vtable slot 1 returns.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) {
  try { const t = p.add(15).readU8();
    if (t & 0x80) return p.readPointer().readUtf8String(p.add(8).readU32());
    return p.readUtf8String(t & 0x0f); } catch (e) { return null; }
}
const fns = {}; const byKey = {}; let rows = 0;
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) {
    const key = str(args[4].add(0x18)); if (!key) return;
    const s = byKey[key] || (byKey[key] = { n: 0, nul: 0, t: 0, f: 0 });
    s.n++; rows++;
    const p6 = args[5];
    if (p6.isNull()) { s.nul++; return; }
    try {
      const fn = p6.readPointer().add(8).readPointer();
      const r = fn.sub(base).toString(16); fns[r] = (fns[r] || 0) + 1;
      const v = new NativeFunction(fn, 'uint8', ['pointer'])(p6);
      if (v) s.t++; else s.f++;
    } catch (e) { s.err = String(e); }
  }
});
rpc.exports = { dump() { return { rows: rows, fns: fns, byKey: byKey }; } };
