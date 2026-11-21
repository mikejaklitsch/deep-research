// Logs the food and clergy/nobles ratio valuations with their inputs (1.4.9 scorer FUN_147ec6750).
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cur = {}; let rows = [];
const DEF = base.add(0x14fb7eb80 - 0x140000000);
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { const country = a[0].readPointer(); let ps = country.add(0x3348).readPointer(); if (ps.isNull()) ps = DEF.readPointer();
    const loc = a[3];
    cur[this.threadId] = { k: str(a[4].add(0x18)), loc: loc.add(0x20).readS32(), emp: S(a[4].add(0x1c0).readS64()),
      total: S(ps.add(0x5e0).readS64()), rel: [loc.add(0xcd8).readS32(), country.add(0x43b4).readS32()],
      cul: [loc.add(0xcd0).readS32(), country.add(0x43b0).readS32()] }; },
  onLeave() { delete cur[this.threadId]; } });
const TAG = { '7ec974a': 'food', '7ecdde5': 'clergy', '7ed0b7d': 'nobles' };
Interceptor.attach(base.add(0x7ed3f50), {
  onEnter(a) { const c = cur[this.threadId]; if (!c) return; const tag = TAG[this.returnAddress.sub(base).toString(16)]; if (!tag) return;
    const sp = this.context.rsp; this.out = a[1];
    const r = [tag, c.k, c.loc, a[2].toInt32(), a[3].readU16(), a[3].add(8).readU32(), S(sp.add(0x30).readS64()), S(sp.add(0x38).readS64())];
    if (tag === 'food') { const p = this.context.rdi; const g = p.readPointer();
      r.push(str(g.add(0x18)), S(p.add(8).readS64()), S(g.add(0x3f0).readS64())); }
    else r.push(c.emp, c.total, c.rel, c.cul);
    this.r = r; },
  onLeave() { if (!this.r) return; this.r.push(S(this.out.readS64())); rows.push(this.r);
    if (rows.length >= 100) { send({ rows }); rows = []; } } });
