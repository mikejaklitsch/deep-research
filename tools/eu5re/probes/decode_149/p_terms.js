// Logs, per scored building, the inputs each term site reads and the value the engine adds to the utility (1.4.9).
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const S = v => v.toString();
// Test session only: report the gate defines, then open the margin gate and the early game gate in memory.
const G = a => base.add(a - 0x140000000);
const before = [G(0x14fb7f430).readS64().toString(), G(0x14fb7f6b0).readS64().toString()];
G(0x14fb7f430).writeS64(int64(-100000000)); G(0x14fb7f6b0).writeS64(int64(0));
send({ rows: [['defines', before]] });
const cur = {}; let rows = []; let calls = 0;
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(a) { calls++;
    cur[this.threadId] = { k: str(a[4].add(0x18)), loc: a[3].add(0x20).readS32(), ev: [] }; this.on = 1; },
  onLeave() { if (!this.on) return; const c = cur[this.threadId]; delete cur[this.threadId];
    const rare = c.ev.some(e => e[0] !== 'add' && e[0] !== 'value' && e[0] !== 'consume' || (e[0] === 'value' && e[1] !== '7ec868f' && e[1] !== '7ec8906'));
    if (rare || calls % 10 === 0) rows.push([c.k, c.loc, c.T, c.m, c.ev]); if (rows.length >= 100) { send({ rows }); rows = []; } } });
function ctx(t) { const c = cur[t.threadId]; if (c && c.T === undefined) {
  c.T = S(t.context.rbp.add(0x7d8).readS64()); c.m = S(t.context.rbp.add(0x7a8).readS64()); } return c; }
function goods(p) { return str(p.readPointer().add(0x18)); }
// table lookups: [tag, site, register holding the value pointer, register holding the (goods, amount) pair]
const T1 = [['consume', 0x7ec9e08, 'rax', 'rbx'], ['export', 0x7eca727, 'rax', 'rdi'], ['produce', 0x7ecb3d7, 'rax', 'rdi'],
            ['pop', 0x7ecb811, 'rax', 'rdi'], ['military', 0x7ecbe90, 'rax', 'rdi']];
for (const [tag, site, vr, pr] of T1) Interceptor.attach(base.add(site), { onEnter() { const c = ctx(this); if (!c) return;
  const x = this.context, p = x[pr];
  c.ev.push([tag, goods(p), S(p.add(8).readS64()), S(x[vr].readS64()), S(x.rbp.add(0x7a8).readS64())]); } });
Interceptor.attach(base.add(0x7ecaf04), { onEnter() { const c = ctx(this); if (!c) return; const x = this.context, e = x.rax;
  c.ev.push(['oversupply', str(x.rsi.add(0x18)), S(x.r15.add(8).readS64()), S(x.r14), S(e.add(0x80).readS64()),
             S(e.add(0x60).readS64()), S(e.add(0x28).readS64()), S(e.add(0x30).readS64())]); } });
const ADDS = { 0x7ec7a0a: 'r12', 0x7ec869e: 'rdi', 0x7ec8915: 'rdi', 0x7ec9428: 'rsi', 0x7ec9759: 'r12', 0x7ec9b19: 'rsi',
  0x7ec9c87: 'rsi', 0x7eca088: 'rsi', 0x7eca09c: 'rsi', 0x7eca8a0: 'r12', 0x7ecaeb3: 'rsi', 0x7ecb1cb: 'rsi', 0x7ecb1df: 'rsi',
  0x7ecb3b7: 'rsi', 0x7ecb5d0: 'rsi', 0x7ecb5e4: 'rsi', 0x7ecb7d7: 'rsi', 0x7ecba10: 'rsi', 0x7ecba24: 'rsi', 0x7ecbe5f: 'rsi',
  0x7ecc090: 'rsi', 0x7ecc0a4: 'rsi', 0x7ecc248: 'r14', 0x7ecddf4: 'r14', 0x7ece234: 'rsi', 0x7eceb8b: 'rdi', 0x7eceef9: 'r9',
  0x7ecf1fc: 'rbx', 0x7ecfabb: 'rbx', 0x7ed0285: 'rbx', 0x7ed0b8c: 'r14' };
// hook the 7-byte 'mov rax, [rbp+0x968]' before each add: the add itself is 3 bytes and can sit before a jump target
for (const [site, r] of Object.entries(ADDS)) Interceptor.attach(base.add(Number(site) - 7), { onEnter() { const c = ctx(this); if (!c) return;
  c.ev.push(['add', Number(site).toString(16), S(this.context[r])]); } });
const lo = base.add(0x7ec6750), hi = base.add(0x7ed1200);
Interceptor.attach(base.add(0x7ed3f50), {
  onEnter(a) { const c = cur[this.threadId]; const r = this.returnAddress;
    if (!c || r.compare(lo) < 0 || r.compare(hi) >= 0) return; this.c = c; this.out = a[1];
    const sp = this.context.rsp;
    this.e = ['value', r.sub(base).toString(16), a[2].toInt32(), a[3].readU16(), a[3].add(8).readU32(),
              S(sp.add(0x30).readS64()), S(sp.add(0x38).readS64())]; },
  onLeave() { if (!this.c) return; this.e.push(S(this.out.readS64())); this.c.ev.push(this.e); } });
