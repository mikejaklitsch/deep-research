const base = Process.getModuleByName('eu5.exe').base;
const mod = Process.getModuleByName('eu5.exe');
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 200) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
function rva(p) { try { const a = p.sub(base); if (a.compare(ptr(0)) >= 0 && a.compare(ptr(mod.size)) < 0) return '0x' + a.add(0x140000000).toString(16); } catch(e){} return null; }
function fn(impl) { try { if (impl.isNull()) return null; const vt = impl.readPointer(); return [rva(vt), rva(vt.add(16).readPointer())]; } catch (e) { return 'ERR'; } }
const tbl = base.add(0xfc0be88 + 0x0).readPointer();
const hdr = []; for (let i = 0; i < 6; i++) hdr.push(base.add(0xfc0be80 + 8 * i).readPointer().toString());
let rows = [['HDR', hdr]];
for (let id = 0; id < 20000; id++) {
  const d = tbl.add(id * 0x168);
  let name; try { name = str(d.add(0x10)); } catch (e) { break; }
  if (name === null) { rows.push(['END', id]); break; }
  const r = { id, name, ty: d.add(0x158).readU8(), f159: d.add(0x159).readU8(), raw: [] };
  for (let o = 0; o < 0x168; o += 8) { const q = d.add(o).readPointer(); const x = rva(q); r.raw.push(x ? x : q.toString()); }
  r.e0 = fn(d.add(0xe0).readPointer());
  const cv = d.add(0x128).readPointer(), cn = d.add(0x134).readS32();
  r.conv = []; for (let i = 0; i < cn && i < 20; i++) r.conv.push(fn(cv.add(0x40 * i + 0x38).readPointer()));
  const cu = d.add(0x140).readPointer(), un = d.add(0x14c).readS32();
  r.curves = []; for (let i = 0; i < un && i < 20; i++) r.curves.push([str(cu.add(0x50 * i + 0x40)), fn(cu.add(0x50 * i + 0x38).readPointer())]);
  rows.push(r);
}
send({ rows });
