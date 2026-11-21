// Converter step inside FUN_147f9a010 (1.4.9): target base value, the converter curve at to and from, the target
// bounds, and the amount and from passed to the target's valuation. onEnter hooks only.
const base = Process.getModuleByName('eu5.exe').base;
const S = v => v.toString(); const cv = {}; let rows = []; let n = 0;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const k = p.add(8).readU32(); if (k > 200) return null; return p.readPointer().readUtf8String(k); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const tbl = base.add(0xfc0be88).readPointer();
const names = {}; function cname(id) { if (!(id in names)) names[id] = str(tbl.add(id * 0x168 + 0x10)); return names[id]; }
Interceptor.attach(base.add(0x7f9cfcc), { onEnter() { const x = this.context; const c = x.rbp.add(0x108);
  cv[this.threadId] = { kto: S(x.rbp.add(0x2c0).readS64()), base: S(x.r14), kind: c.add(0x80).readU8(),
    p: [0, 1, 2, 3, 4].map(i => S(c.add(8 * i).readS64())) }; } });
Interceptor.attach(base.add(0x7f9cfed), { onEnter() { const x = this.context; const c = cv[this.threadId]; if (!c) return;
  c.kfrom = S(x.rbp.add(0x2c0).readS64()); c.lo = S(x.rbp.add(0x380).readS64()); c.hi = S(x.rbp.add(0x388).readS64());
  c.to = S(x.rbp.add(0x298).readS64()); c.from = S(x.r13); } });
Interceptor.attach(base.add(0x7f9d286), { onEnter() { const x = this.context; const c = cv[this.threadId]; delete cv[this.threadId];
  if (!c || n > 200000) return; n++;
  c.cur = cname(x.r8.toInt32()); c.amt = S(x.rsp.add(0x20).readS64()); c.cfrom = S(x.rsp.add(0x28).readS64());
  rows.push(c); if (rows.length >= 500) { send({ rows }); rows = []; } } });
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 5000);
