// Logs the scripted utility script results (FUN_144a10fa0 for construction, FUN_144a11450 for mode 1) and the
// value the scorer adds at 0x147ed0285 (hooked at the 7-byte load before it).
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cur = {}; let rows = [];
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { cur[this.threadId] = { r: [str(a[4].add(0x18)), a[3].add(0x20).readS32(), a[4].add(0x674).readU8(), a[4].add(0xd8d).readU8()], ev: [] }; },
  onLeave() { const c = cur[this.threadId]; delete cur[this.threadId]; if (!c || !c.ev.length) return;
    rows.push(c.r.concat([c.ev])); if (rows.length >= 300) { send({ rows }); rows = []; } } });
for (const [tag, rva] of [['construct', 0x4a10fa0], ['mode1', 0x4a11450]]) {
  Interceptor.attach(base.add(rva), {
    onEnter(a) { this.c = cur[this.threadId]; this.o = a[1]; },
    onLeave() { if (this.c) this.c.ev.push([tag, S(this.o.readS64())]); } });
}
Interceptor.attach(base.add(0x7ed0285 - 7), { onEnter() { const c = cur[this.threadId]; if (!c) return;
  c.ev.push(['add', S(this.context.rbx)]); } });
