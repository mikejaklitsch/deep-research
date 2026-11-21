// Logs the export unit value inputs per trade (1.4.9 FUN_147ee9180): supply, demand, market table, profit, volume, v.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const st = {}; let rows = [];
Interceptor.attach(base.add(0x7ee92a2), { onEnter() { st[this.threadId] = { s: S(this.context.rax.add(0x28).readS64()) }; } });
Interceptor.attach(base.add(0x7ee9363), { onEnter() { const x = this.context, c = st[this.threadId] || {};
  c.r = [str(x.r12.add(0x20).readPointer().add(0x18)), c.s, S(x.r15), S(x.r14), S(x.rbp.add(0x230).readS64()),
         S(x.r12.add(0x30).readS64()), x.r13.toString()]; st[this.threadId] = c; } });
Interceptor.attach(base.add(0x7ee9970), { onEnter() { const x = this.context, c = st[this.threadId]; if (!c || !c.r) return;
  rows.push(c.r.concat([S(x.r14), S(x.rax.readS64())])); c.r = null;
  if (rows.length >= 200) { send({ rows }); rows = []; } } });
