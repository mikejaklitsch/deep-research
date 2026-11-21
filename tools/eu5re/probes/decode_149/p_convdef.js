// Converter definitions in FUN_147f9a010 (1.4.9): the converter lambda, its target currency, curve kind and
// p0..p4, the curve inputs (from, to) and outputs. Up to 300 rows per lambda. onEnter hooks only.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const k = p.add(8).readU32(); if (k > 200) return null; return p.readPointer().readUtf8String(k); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const tbl = base.add(0xfc0be88).readPointer();
const names = {}; function cname(id) { if (id < 0) return null; if (!(id in names)) names[id] = str(tbl.add(id * 0x168 + 0x10)); return names[id]; }
const S = v => v.toString(); const fn = {}, cur = {}, seen = {}; let rows = [];
Interceptor.attach(base.add(0x7f9c7f0), { onEnter() { fn[this.threadId] = this.context.rax.sub(base).toString(16); } });
Interceptor.attach(base.add(0x7f9c834), { onEnter() { const x = this.context; const f = fn[this.threadId];
  if (!f || (seen[f] = (seen[f] || 0) + 1) > 300) { cur[this.threadId] = null; return; }
  const c = x.rbp.add(0x108);
  cur[this.threadId] = { fn: f, tgt: cname(x.rbp.add(0x100).readS32()), kind: c.add(0x80).readU8(),
    p: [0, 1, 2, 3, 4].map(i => S(c.add(8 * i).readS64())), from: S(x.r13), to: S(x.rbp.add(0x298).readS64()) }; } });
Interceptor.attach(base.add(0x7f9c862), { onEnter() { const r = cur[this.threadId]; cur[this.threadId] = null; if (!r) return;
  r.kfrom = S(this.context.rbp.add(0x380).readS64()); r.kto = S(this.context.rbp.add(0x2c0).readS64());
  rows.push(r); if (rows.length >= 200) { send({ rows }); rows = []; } } });
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 3000);
