const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const mg = new NativeFunction(base.add(0x3958370), 'pointer', ['pointer', 'pointer']);
const cur = {}; let rows = [];
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { cur[this.threadId] = { k: str(args[4].add(0x18)), loc: args[3].add(0x20).readS32() }; },
  onLeave() { delete cur[this.threadId]; }
});
Interceptor.attach(base.add(0x7ec9e08), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  const rbx = this.context.rbx, r13 = this.context.r13;
  try {
  const gp = rbx.readPointer(); const market = r13.add(8).readPointer();
  const e = mg(market.add(0xb0), gp);
  const f = o => e.add(o).readS64().toString();
  rows.push([c.k, c.loc, str(gp.add(0x18)), rbx.add(8).readS64().toString(), this.context.rax.readS64().toString(),
     gp.add(0x410).readS64().toString(), f(0x28), f(0x30), f(0xe8), f(0xa0), f(0x50), f(0x60), market.toString()]);
  } catch (err) { rows.push(['ERR', String(err)]); }
  if (rows.length >= 300) { send({ rows }); rows = []; } } });
