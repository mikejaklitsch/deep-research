// Logs the loan interest curve and its slope at the gold (1.4.9, FUN_147fa2670, FUN_147e96c60). verify.py --discount.
// Load into a running hook session: echo "load <this.js>|<out.jsonl>" > <capture>.cmd
const base = Process.getModuleByName('eu5.exe').base;
const F = 1073741824;
function s64(p) { const u = uint64(p.toString());
  if (u.compare(uint64('0x8000000000000000')) >= 0) return -uint64('0xffffffffffffffff').sub(u).add(1).toNumber();
  return u.toNumber(); }
const st = {}; const rows = [];
setInterval(() => { if (rows.length) send({ rows: rows.splice(0) }); }, 2000);
Interceptor.attach(base.add(0x7fa2670), {
  onEnter(a) { st[this.threadId] = this.r = { c: a[1].add(0x10).readU32(), g: s64(a[2]) / F, l: s64(a[4]) / 1e5, k: [] }; },
  onLeave() { delete st[this.threadId]; rows.push(['E', this.r.c, this.r.g, this.r.l, this.r.k]); } });
Interceptor.attach(base.add(0x7e96c60), {
  onEnter(a) { this.s = st[this.threadId]; if (this.s) { this.o = a[1];
    this.p = [0, 1, 2, 3, 4].map(i => a[0].add(8 * i).readS64() / F); this.x = s64(a[2]) / F; } },
  onLeave() { if (this.s) this.s.k.push([this.p, this.x, this.o.readS64() / F]); } });
