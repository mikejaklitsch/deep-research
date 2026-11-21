const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const cur = {}; let rows = []; let vt = {};
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { cur[this.threadId] = { k: str(args[4].add(0x18)), loc: args[3].add(0x20).readS32() }; },
  onLeave() { delete cur[this.threadId]; }
});
Interceptor.attach(base.add(0x7ec9de0), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  const r13 = this.context.r13; try { const o = r13.add(0x10); const f = o.readPointer().add(8).readPointer().sub(base); vt[f.toString(16)] = (vt[f.toString(16)]||0)+1; } catch(e){} } });
Interceptor.attach(base.add(0x7ec9e08), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  const rbx = this.context.rbx, rbp = this.context.rbp;
  c.g = str(rbx.readPointer().add(0x18)); c.amt = rbx.add(8).readS64().toString(); c.val = this.context.rax.readS64().toString();
  c.s = [rbp.add(0x7d8).readS64().toString(), rbp.add(0x7f8).readS64().toString(), rbp.add(0x7e0).readS64().toString()]; } });
Interceptor.attach(base.add(0x7eca039), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  rows.push([c.k, c.loc, c.g, c.amt, c.val, this.context.rsi.toString(), c.s]);
  if (rows.length >= 300) { send({ rows, vt }); rows = []; } } });
