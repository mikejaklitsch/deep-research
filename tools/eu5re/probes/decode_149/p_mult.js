// Logs the profit gate, "Peasants in city" and "Per capita factor" inputs and results (1.4.9 scorer FUN_147ec6750).
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cur = {}; let rows = [];
const inst = new NativeFunction(base.add(0x35c4d0), 'pointer', ['pointer']);
const rural = new NativeFunction(base.add(0x4a12380), 'uint8', ['pointer']);
let PT = null;
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { if (!PT) { const s = inst(base.add(0x14fb240f8 - 0x140000000)).readPointer();
      PT = { peasants: s.add(0x1008).readPointer().toString(), laborers: s.add(0x1018).readPointer().toString() }; }
    const loc = a[3], type = a[4]; const pt = type.add(0x1b0).readPointer().toString();
    cur[this.threadId] = { r: [str(type.add(0x18)), loc.add(0x20).readS32(), pt === PT.peasants ? 'peasants' : pt === PT.laborers ? 'laborers' : 'other',
      rural(type), loc.add(0xd38).readPointer().add(0x308).readU8(), S(type.add(0x1c0).readS64())], ev: [] }; },
  onLeave() { const c = cur[this.threadId]; delete cur[this.threadId]; if (!c) return;
    rows.push(c.r.concat([c.ev])); if (rows.length >= 300) { send({ rows }); rows = []; } } });
Interceptor.attach(base.add(0x7ec8df8), { onEnter() { const c = cur[this.threadId]; if (!c) return; const b = this.context.rbp;
  const lst = b.add(0x4e0).readPointer(), n = b.add(0x4ec).readS32(); const pr = [];
  for (let i = 0; i < n; i++) { const g = lst.add(16 * i).readPointer(); pr.push(S(g.add(0x410).readS64())); }
  c.ev.push(['gate', S(b.add(0x7a8).readS64()), S(b.add(0x800).readS64()), b.add(0xa00).readPointer().add(0xd94).readU8(),
             b.add(0x7cc).readU8(), pr]); } });
Interceptor.attach(base.add(0x7eca4b0), { onEnter() { const c = cur[this.threadId]; if (c) c.ev.push(['toolow']); } });
Interceptor.attach(base.add(0x7ecf4c0), { onEnter() { const c = cur[this.threadId]; if (c) c.ev.push(['peasants_in_city']); } });
Interceptor.attach(base.add(0x7ed59c5), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  c.ev.push(['pop', S(this.context.r14), S(this.context.rsp.add(0x30).readS64())]); } });
Interceptor.attach(base.add(0x7ed58e0), {
  onEnter(a) { this.c = cur[this.threadId]; this.o = a[0]; this.e = S(a[2]); },
  onLeave() { if (this.c) this.c.ev.push(['percapita', this.e, S(this.o.readS64())]); } });
