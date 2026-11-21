// Delay discount in FUN_147fa0b90 (1.4.9): the d and delay passed to the power function FUN_14819b1a0, the inner
// valuation result and the power, and the final result. The caller of FUN_147ed3f50 tags profit (0x147ec868f) and
// estate (0x147ec8906) valuations of the building scorer.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString(); const cand = {}, tag = {}; let rows = [];
const TAGS = { '7ec868f': 'profit', '7ec8906': 'estate' };
Interceptor.attach(base.add(0x7ec6750), { onEnter(a) { cand[this.threadId] = [str(a[4].add(0x18)), a[3].add(0x20).readS32()]; } });
Interceptor.attach(base.add(0x7ed3f50), { onEnter() { const r = this.returnAddress.sub(base).toString(16);
  tag[this.threadId] = TAGS[r.slice(-7)] || null; } });
Interceptor.attach(base.add(0x7fa0b90), {
  onEnter(a) { const t = tag[this.threadId]; tag[this.threadId] = null; if (!t) return;
    this.r = { tag: t, c: cand[this.threadId], mode: a[4].toInt32(), amt: S(a[5]), delay: S(this.context.rsp.add(0x40).readS64()), ev: [] };
    this.out = a[1]; this.th = this.threadId; cur[this.threadId] = this.r; },
  onLeave() { if (!this.r) return; delete cur[this.th]; this.r.res = S(this.out.readS64()); rows.push(this.r);
    if (rows.length >= 300) { send({ rows }); rows = []; } } });
const cur = {};
Interceptor.attach(base.add(0x7fa10c0), { onEnter() { const r = cur[this.threadId]; if (r) r.ev.push(['pow_in', S(this.context.rdx), S(this.context.r8)]); } });
Interceptor.attach(base.add(0x7fa10c8), { onEnter() { const r = cur[this.threadId]; if (r) r.ev.push(['pow_out', S(this.context.rax), S(this.context.rsp.add(0xc0).readS64())]); } });
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 5000);
