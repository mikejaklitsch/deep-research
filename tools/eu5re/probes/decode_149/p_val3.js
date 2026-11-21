// Records the inside of each currency valuation (FUN_147f9a010, 1.4.9): the curve increments, the inherent value
// (descriptor +0x120), the total before and after the time factor, and each converter result by path. One top
// level valuation tree in 4 is logged. Only FUN_147f9a010 has an onLeave here.
const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 200) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const tbl = base.add(0xfc0be88).readPointer();
const names = {}; function cname(id) { if (!(id in names)) names[id] = str(tbl.add(id * 0x168 + 0x10)); return names[id]; }
const S = v => v.toString();
const st = {}; let rows = []; let seq = 0, trees = 0, nrows = 0;
function top(t) { const s = st[t]; return s && s.length ? s[s.length - 1] : null; }
Interceptor.attach(base.add(0x7f9a010), {
  onEnter(a) { const t = this.threadId; const s = st[t] || (st[t] = []);
    if (!s.length) { trees++; if (trees % 4 || nrows > 300000) { s.push(null); this.skip = true; return; } }
    else if (s[s.length - 1] === null) { s.push(null); this.skip = true; return; }
    const sp = this.context.rsp; const id = seq++;
    const r = { id, par: s.length ? s[s.length - 1].id : -1, cur: cname(a[2].toInt32()), tt: a[3].readU16(), tid: a[3].add(8).readU32(),
      amt: S(sp.add(0x28).readS64()), from: S(sp.add(0x30).readS64()), time: S(sp.add(0x40).readS64()), ev: [] };
    this.r = r; this.out = a[1]; s.push(r); },
  onLeave() { const s = st[this.threadId]; s.pop(); if (this.skip) return; const r = this.r;
    r.res = S(this.out.readS64()); rows.push(r); nrows++; if (rows.length >= 400) { send({ rows }); rows = []; } } });
function ev(rva, f) { Interceptor.attach(base.add(rva), { onEnter() { const r = top(this.threadId); if (r) r.ev.push(f(this.context)); } }); }
ev(0x7f9b92b, x => ['curve', S(x.rbp.add(0x100).readS64()), S(x.rbp.add(0x380).readS64()), S(x.rbp.add(0xc0).readS64()), S(x.rsi)]);
ev(0x7f9c0e3, x => ['inherent', S(x.rdi)]);
ev(0x7f9c6e9, x => ['pre', S(x.r13.readS64()), S(x.rbp.add(0x3d8).readS64())]);
ev(0x7f9c756, x => ['post', S(x.r13.readS64())]);
ev(0x7f9cb12, x => ['cb', S(x.rbp.add(0x3f0).readS64())]);
ev(0x7f9d28c, x => ['rec', S(x.rbp.add(0x2c0).readS64())]);
ev(0x7f9c909, x => ['tbl', S(x.rcx)]);
// Recursion closure: the table entry for this currency (echo amount from converters further down), to - from,
// time, [rbp+0xd8] and the total; then the ratio and the monthly flag; then the discount d.
ev(0x7f9d3b0, x => ['echo', S(x.rax.readS64()), S(x.rbp.add(0xe8).readS64()), S(x.rbp.add(0x3d8).readS64()),
  S(x.rbp.add(0xd8).readS64()), S(x.rbp.add(0x328).readPointer().readS64())]);
ev(0x7f9d53a, x => ['ratio', S(x.rsi), x.rbp.add(0x308).readPointer().add(0x158).readU8()]);
ev(0x7f9d581, x => ['d', S(x.rbp.add(0x100).readS64())]);
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 5000);
