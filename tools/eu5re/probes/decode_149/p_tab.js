const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
let rows = []; let seq = 0;
function flush() { if (rows.length >= 400) { send({ rows }); rows = []; } }
Interceptor.attach(base.add(0x7ea5afc), { onEnter() { const c = this.context;
  let g = null; try { g = str(c.rsi.readPointer().add(0x18)); } catch (e) {}
  rows.push(['A', seq++, this.threadId, c.r13.toString(), g, c.rsi.readPointer().toString(), c.rsi.add(8).readS64().toString()]); flush(); } });
const mg = new NativeFunction(base.add(0x3958370), 'pointer', ['pointer', 'pointer']);
Interceptor.attach(base.add(0x7ec9e08), { onEnter() { const c = this.context;
  let g = null; try { g = str(c.rbx.readPointer().add(0x18)); } catch (e) {}
  rows.push(['S', seq++, this.threadId, c.r13.add(0x10).toString(), g, c.rbx.add(8).readS64().toString(), c.rax.readS64().toString()]); flush(); } });
