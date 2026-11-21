// Snapshot cases for converter lambdas (call at 0x147f9c801). onEnter freezes the worker thread and sends the
// registers and its whole stack; the runner (snap_handler.py) emulates the lambda on the frozen game and saves the
// pages it read, then posts 'go<tid>'. The second hook sends the curve the game built, keyed by seq, as a check.
const base = Process.getModuleByName('eu5.exe').base;
const S = v => v.toString(); const seen = {}, cur = {}; let seq = 0;
const HX = []; for (let i = 0; i < 256; i++) HX.push(i.toString(16).padStart(2, '0'));
const hex = (p, n) => { const a = new Uint8Array(p.readByteArray(n)); const o = new Array(a.length); for (let i = 0; i < a.length; i++) o[i] = HX[a[i]]; return o.join(''); };
const MAX = 6; const WANT = { '824ee10': 1, '821bd60': 1 };
Interceptor.attach(base.add(0x7f9c7f0), { onEnter() { const x = this.context; const f = x.rax.sub(base).toString(16);
  cur[this.threadId] = null; if (!WANT[f]) return;
  if ((seen[f] = (seen[f] || 0) + 1) > MAX) return;
  const rg = Process.findRangeByAddress(x.rsp); let n = rg.base.add(rg.size).sub(x.rsp).toInt32(); if (n > 0x80000) n = 0x80000;
  const id = ++seq; cur[this.threadId] = id;
  send({ freeze: { seq: id, fn: f, tid: this.threadId, obj: S(x.rcx), rbp: S(x.rbp), r12: S(x.r12), r14: S(x.r14), rsp: S(x.rsp), stk: hex(x.rsp, n) } });
  recv('go' + this.threadId, () => {}).wait(); } });
Interceptor.attach(base.add(0x7f9c834), { onEnter() { const id = cur[this.threadId]; cur[this.threadId] = null; if (!id) return;
  const c = this.context.rbp.add(0x108);
  send({ check: { seq: id, kind: c.add(0x80).readU8(), p: [0, 1, 2, 3, 4].map(i => S(c.add(8 * i).readS64())) } }); } });
