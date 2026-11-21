// Cases for live replay of converter lambdas (call at 0x147f9c801): lambda, registers, the worker's whole stack from
// rsp to its top (the lambdas read an evaluation context on the caller's frames), then the curve it built.
const base = Process.getModuleByName('eu5.exe').base;
const S = v => v.toString(); const cur = {}, seen = {}; let rows = [];
const HX = []; for (let i = 0; i < 256; i++) HX.push(i.toString(16).padStart(2, '0'));
const hex = (p, n) => { const a = new Uint8Array(p.readByteArray(n)); const o = new Array(a.length); for (let i = 0; i < a.length; i++) o[i] = HX[a[i]]; return o.join(''); };
const MAX = parseInt('6');
Interceptor.attach(base.add(0x7f9c7f0), { onEnter() { const x = this.context; const f = x.rax.sub(base).toString(16);
  if ((seen[f] = (seen[f] || 0) + 1) > MAX) { cur[this.threadId] = null; return; }
  const rg = Process.findRangeByAddress(x.rsp); const top = rg.base.add(rg.size); let n = top.sub(x.rsp).toInt32(); if (n > 0x80000) n = 0x80000;
  cur[this.threadId] = { fn: f, tid: this.threadId, obj: S(x.rcx), rbp: S(x.rbp), r12: S(x.r12), r14: S(x.r14), rsp: S(x.rsp), stk: hex(x.rsp, n) }; } });
Interceptor.attach(base.add(0x7f9c834), { onEnter() { const r = cur[this.threadId]; cur[this.threadId] = null; if (!r) return;
  const c = this.context.rbp.add(0x108); r.kind = c.add(0x80).readU8(); r.p = [0, 1, 2, 3, 4].map(i => S(c.add(8 * i).readS64()));
  r.tgt = this.context.rbp.add(0x100).readS32(); send({ rows: [r] }); } });
