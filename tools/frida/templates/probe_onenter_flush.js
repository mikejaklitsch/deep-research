// Logs the profit gate, "Peasants in city" and "Per capita factor" inputs and results (1.4.9 scorer FUN_147ec6750).
// The hooks only read registers and memory. Calling engine functions from a hook can deadlock the game: the
// database instance getter FUN_14035c4d0 takes a read lock while the hook holds the Frida script lock.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cur = {}; let rows = [];
function ctx(t) { return cur[t.threadId]; }
// Only the scorer entry is hooked: a second onLeave listener on the scorer (from another script) stops every
// onLeave on it. The thread's previous candidate is sent when the next one starts.
function flush(t) { const c = cur[t]; if (c) { rows.push(c.r.concat([c.ev])); if (rows.length >= 300) { send({ rows }); rows = []; } } }
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { flush(this.threadId); const loc = a[3], type = a[4];
    cur[this.threadId] = { r: [str(type.add(0x18)), loc.add(0x20).readS32(), loc.add(0xd38).readPointer().add(0x308).readU8(),
      S(type.add(0x1c0).readS64())], ev: [] }; } });
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 5000);
// Profit gate: margin, profit, type +0xd94, upgrade flag and the ai_rgo_expansion_priority of each output.
Interceptor.attach(base.add(0x7ec8df8), { onEnter() { const c = ctx(this); if (!c) return; const b = this.context.rbp;
  const lst = b.add(0x4e0).readPointer(), n = b.add(0x4ec).readS32(); const pr = [];
  for (let i = 0; i < n; i++) pr.push(S(lst.add(16 * i).readPointer().add(0x410).readS64()));
  c.ev.push(['gate', S(b.add(0x7a8).readS64()), S(b.add(0x800).readS64()), b.add(0xa00).readPointer().add(0xd94).readU8(),
             b.add(0x7cc).readU8(), pr]); } });
Interceptor.attach(base.add(0x7eca4b0), { onEnter() { const c = ctx(this); if (c) c.ev.push(['toolow']); } });
// Pop type check: rax = the building pop type, rsi = the database instance (+0x1008 peasants, +0x1018 laborers).
Interceptor.attach(base.add(0x7ecf408), { onEnter() { const c = ctx(this); if (!c) return; const x = this.context;
  const pt = x.rax.toString(); c.ev.push(['poptype', pt === x.rsi.add(0x1008).readPointer().toString() ? 'peasants'
    : pt === x.rsi.add(0x1018).readPointer().toString() ? 'laborers' : 'other']); } });
// FUN_144a12380 result (the rural rank allows the building), read after the call.
Interceptor.attach(base.add(0x7ecf487), { onEnter() { const c = ctx(this); if (c) c.ev.push(['rural', this.context.rax.and(0xff).toInt32()]); } });
Interceptor.attach(base.add(0x7ecf4c0), { onEnter() { const c = ctx(this); if (c) c.ev.push(['peasants_in_city']); } });
// Per capita: r14 = location peasants, [rsp+0x30] = location pop, after the pop getter.
Interceptor.attach(base.add(0x7ed59c5), { onEnter() { const c = ctx(this); if (!c) return;
  c.ev.push(['pop', S(this.context.r14), S(this.context.rsp.add(0x30).readS64())]); } });
Interceptor.attach(base.add(0x7ed58e0), {
  onEnter(a) { this.c = ctx(this); this.o = a[0]; this.e = S(a[2]); },
  onLeave() { if (this.c) this.c.ev.push(['percapita', this.e, S(this.o.readS64())]); } });
// Scripted utility: the script result (FUN_144a10fa0 construction, FUN_144a11450 mode 1) and the value added at
// 0x147ed0285 (rbx, hooked at the 7-byte load before the add).
for (const [tag, rva] of [['construct', 0x4a10fa0], ['mode1', 0x4a11450]]) {
  Interceptor.attach(base.add(rva), {
    onEnter(a) { this.c = ctx(this); this.o = a[1]; },
    onLeave() { if (this.c) this.c.ev.push([tag, S(this.o.readS64())]); } });
}
Interceptor.attach(base.add(0x7ed0285 - 7), { onEnter() { const c = ctx(this); if (c) c.ev.push(['scripted', S(this.context.rbx)]); } });
