const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const out = [];
try { const s = base.add(0xfb240f8).readPointer();
  for (let o = 0xf60; o <= 0x1070; o += 8) { const p = s.add(o).readPointer(); let nm = null;
    for (const k of [0x8, 0x10, 0x18, 0x20, 0x28]) { try { const v = str(p.add(k)); if (v && /^[a-z_]+$/.test(v)) { nm = [k, v]; break; } } catch (e) {} }
    out.push([o.toString(16), nm]); } } catch (e) { out.push(String(e)); }
try { const s = base.add(0xfb23fe0).readPointer();
  for (const o of [0xf60, 0xf68, 0xf70, 0xf78, 0xf80, 0xf88, 0xf90]) { const p = s.add(o).readPointer(); let nm = null;
    for (const k of [0x8, 0x10, 0x18, 0x20, 0x28]) { try { const v = str(p.add(k)); if (v && /^[a-z_]+$/.test(v)) { nm = [k, v]; break; } } catch (e) {} }
    out.push(['R' + o.toString(16), nm]); } } catch (e) { out.push(String(e)); }
send({ rows: [out] });
