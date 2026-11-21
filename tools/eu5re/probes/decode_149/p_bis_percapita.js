// Logs the profit gate, "Peasants in city" and "Per capita factor" inputs and results (1.4.9 scorer FUN_147ec6750).
// The hooks only read registers and memory. Calling engine functions from a hook can deadlock the game: the
// database instance getter FUN_14035c4d0 takes a read lock while the hook holds the Frida script lock.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cur = {}; let rows = [];
function ctx(t) { return cur[t.threadId]; }
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { const loc = a[3], type = a[4];
    cur[this.threadId] = { r: [str(type.add(0x18)), loc.add(0x20).readS32(), loc.add(0xd38).readPointer().add(0x308).readU8(),
      S(type.add(0x1c0).readS64())], ev: [] }; },
  onLeave() { const c = cur[this.threadId]; delete cur[this.threadId]; if (!c) return;
    rows.push(c.r.concat([c.ev])); if (rows.length >= 300) { send({ rows }); rows = []; } } });
// Per capita: r14 = location peasants, [rsp+0x30] = location pop, after the pop getter.
Interceptor.attach(base.add(0x7ed59c5), { onEnter() { const c = ctx(this); if (!c) return;
  c.ev.push(['pop', S(this.context.r14), S(this.context.rsp.add(0x30).readS64())]); } });
Interceptor.attach(base.add(0x7ed58e0), {
  onEnter(a) { this.c = ctx(this); this.o = a[0]; this.e = S(a[2]); },
  onLeave() { if (this.c) this.c.ev.push(['percapita', this.e, S(this.o.readS64())]); } });
