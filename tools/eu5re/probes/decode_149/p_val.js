const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 200) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const tbl = base.add(0xfc0be88).readPointer();
const names = {}; function cname(id) { if (!(id in names)) names[id] = str(tbl.add(id * 0x168 + 0x10)); return names[id]; }
const F = 1073741824;
function fx(v) { return Number(v) / F; }
let rows = []; let n = 0; const st = {}; let seq = 0; const insc = {};
Interceptor.attach(base.add(0x7ec6750), {
  onEnter(args) { if (n > 400000) return; insc[this.threadId] = 1; this.on = true;
    rows.push(['B', seq++, this.threadId, str(args[4].add(0x18)), args[3].add(0x20).readS32()]); },
  onLeave() { if (this.on) { delete insc[this.threadId]; rows.push(['E', this.threadId, fx(this.context.rax.isNull() ? 0 : 0)]); } } });
function flush() { if (rows.length >= 500) { send({ rows }); rows = []; } }
Interceptor.attach(base.add(0x7f9a010), {
  onEnter(args) { if (n > 400000 || !insc[this.threadId]) return; n++;
    const t = this.threadId; const s = st[t] || (st[t] = []);
    this.out = args[1]; this.id = seq++;
    const sp = this.context.rsp;
    const tg = args[3];
    rows.push(['C', this.id, t, s.length ? s[s.length - 1] : -1, cname(args[2].toInt32()), tg.readU16(), tg.add(8).readU32(),
      fx(sp.add(0x28).readS64()), fx(sp.add(0x30).readS64()), fx(sp.add(0x40).readS64())]);
    s.push(this.id); this.on = true; flush(); },
  onLeave() { if (!this.on) return; const s = st[this.threadId]; s.pop();
    rows.push(['R', this.id, fx(this.out.readS64())]); flush(); } });
Interceptor.attach(base.add(0x7e97210), {
  onEnter(args) { const s = st[this.threadId]; if (!s || !s.length) return;
    this.o = args[1]; const c = args[0]; this.k = c.add(0x80).readU8();
    this.p = [0,1,2,3,4].map(i => fx(c.add(8 * i).readS64())); this.x = fx(args[2]); this.par = s[s.length - 1]; this.on = true; },
  onLeave() { if (!this.on) return; rows.push(['K', this.par, this.k, this.p, this.x, fx(this.o.readS64())]); flush(); } });
