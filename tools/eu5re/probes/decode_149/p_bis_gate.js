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
// Profit gate: margin, profit, type +0xd94, upgrade flag and the ai_rgo_expansion_priority of each output.
Interceptor.attach(base.add(0x7ec8df8), { onEnter() { const c = ctx(this); if (!c) return; const b = this.context.rbp;
  const lst = b.add(0x4e0).readPointer(), n = b.add(0x4ec).readS32(); const pr = [];
  for (let i = 0; i < n; i++) pr.push(S(lst.add(16 * i).readPointer().add(0x410).readS64()));
  c.ev.push(['gate', S(b.add(0x7a8).readS64()), S(b.add(0x800).readS64()), b.add(0xa00).readPointer().add(0xd94).readU8(),
             b.add(0x7cc).readU8(), pr]); } });
Interceptor.attach(base.add(0x7eca4b0), { onEnter() { const c = ctx(this); if (c) c.ev.push(['toolow']); } });