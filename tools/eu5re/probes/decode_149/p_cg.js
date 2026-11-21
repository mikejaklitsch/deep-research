const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const mget = new NativeFunction(base.add(0x1400562e0 - 0x140000000), 'pointer', ['pointer']);
const gent = new NativeFunction(base.add(0x3958370), 'pointer', ['pointer', 'pointer']);
const D = 100000, F = 1073741824;
let rows = []; let n = 0; const on = {};
function flush(f) { if (rows.length >= 200 || f) { send({ rows }); rows = []; } }
Interceptor.attach(base.add(0x7ed4a70), {
  onEnter(args) { if (n > 6000) return; n++;
    const sp = this.context.rsp; const loc = sp.add(0x28).readPointer(); const lst = sp.add(0x30).readPointer();
    this.ctx = args[0]; this.out = args[1]; this.before = this.out.readS64();
    const mk = mget(loc.add(0xd80));
    const a = lst.readPointer(), c = lst.add(0xc).readS32(); const g = [];
    for (let i = 0; i < c && i < 12; i++) { const gd = a.add(16 * i).readPointer(); const amt = a.add(16 * i + 8).readS64();
      let f = null; try { const e = gent(mk.add(0xb0), gd); f = [0x28, 0x30, 0xe8, 0x50, 0x80, 0x60].map(o => Number(e.add(o).readS64()) / D); f.push(e.add(0x58).readU8()); } catch (err) { f = String(err); }
      g.push([str(gd.add(0x18)), Number(amt) / D, Number(gd.add(0x410).readS64()) / D, Number(gd.add(1000).readS64()) / D, f]); }
    on[this.threadId] = this.vals = []; this.r = ['G', loc.add(0x20).readS32(), mk.toString(), sp.add(0x38).readU8(), g]; this.ok = true; },
  onLeave() { if (!this.ok) return; delete on[this.threadId];
    this.r.push(this.vals, Number(this.out.readS64() - this.before) / F, Number(this.ctx.add(0xc80).readS64()) / F);
    rows.push(this.r); flush(); } });
Interceptor.attach(base.add(0x264750), { onLeave(ret) { const v = on[this.threadId]; if (!v) return;
  try { v.push(Number(ret.readS64()) / D); } catch (e) { v.push(null); } } });
