// Snapshot cases for the valuation's weight (+0xe0) and inherent (+0x120) virtual calls in FUN_147f9a010 (1.4.9).
// The hook sits before the call (rcx = object, rax = vtable), freezes the thread and sends the call's registers and
// the stack; snap_handler.py runs the call in unicorn and saves the pages it read. The check hook after the call
// sends the value the game got. 6 cases per (site, function).
const base = Process.getModuleByName('eu5.exe').base;
const S = v => v.toString(); const seen = {}, cur = {}; let seq = 0;
const HX = []; for (let i = 0; i < 256; i++) HX.push(i.toString(16).padStart(2, '0'));
const hex = (p, n) => { const a = new Uint8Array(p.readByteArray(n)); const o = new Array(a.length); for (let i = 0; i < a.length; i++) o[i] = HX[a[i]]; return o.join(''); };
const MAX = 6;
function site(at, check, outOff, tag) {
  Interceptor.attach(base.add(at), { onEnter() { const x = this.context; cur[this.threadId] = null;
    const fn = x.rax.add(0x10).readPointer(); const f = tag + ':' + fn.sub(base).toString(16);
    if ((seen[f] = (seen[f] || 0) + 1) > MAX) return;
    const rg = Process.findRangeByAddress(x.rsp); let n = rg.base.add(rg.size).sub(x.rsp).toInt32(); if (n > 0x80000) n = 0x80000;
    const id = ++seq; cur[this.threadId] = id;
    send({ freeze: { mode: 'vcall', site: tag, seq: id, fn: '0x' + fn.sub(base).add(0x140000000).toString(16), tid: this.threadId,
      rcx: S(x.rcx), rdx: S(x.rbp.add(outOff)), r8: S(x.rbp.add(0x380)), r9: S(x.rbp.add(0x100)), rsp: S(x.rsp), stk: hex(x.rsp, n) } });
    recv('go' + this.threadId, () => {}).wait(); } });
  Interceptor.attach(base.add(check), { onEnter() { const id = cur[this.threadId]; cur[this.threadId] = null; if (!id) return;
    send({ check: { seq: id, kind: 'v', p: [S(this.context.rbp.add(outOff).readS64()), '0', '0', '0', '0'] } }); } });
}
site(0x7f9b702, 0x7f9b71b, 0x2c0, 'weight');
site(0x7f9c036, 0x7f9c052, 0x3f0, 'inherent');
