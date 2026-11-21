const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
let rows = []; let n = 0;
Interceptor.attach(base.add(0x7ea54a3), { onEnter() { if (n > 3000) return; n++; const e = this.context.r13;
  try { const t = e.add(0x10).readPointer(); const lst = e.add(0x18).readPointer(), cnt = e.add(0x24).readS32();
    const pms = []; for (let i = 0; i < cnt && i < 6; i++) { const pm = lst.add(8 * i).readPointer(); const gl = pm.readPointer();
      const g = []; if (!gl.isNull()) { const a = gl.readPointer(), c = gl.add(0xc).readS32(); for (let j = 0; j < c && j < 8; j++) g.push([str(a.add(16*j).readPointer().add(0x18)), a.add(16*j+8).readS64().toString()]); }
      pms.push([str(pm.add(0x18)), str(pm.add(0x8)), g]); }
    rows.push([str(t.add(0x18)), e.add(0x69).readU8(), cnt, pms, [e.add(0x20).readS32(), e.add(0x28).readS64().toString(), e.add(0x30).readS64().toString()]]);
  } catch (err) { rows.push(['ERR', String(err)]); }
  if (rows.length >= 200) { send({ rows }); rows = []; } } });
