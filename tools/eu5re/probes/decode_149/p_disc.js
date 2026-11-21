const base = Process.getModuleByName('eu5.exe').base;
const F = 1073741824;
const st = {};
const rows = [];
function flush() { if (rows.length) send({ rows: rows.splice(0) }); }
setInterval(flush, 2000);
Interceptor.attach(base.add(0x7fa1160), {
  onEnter(a) { this.p1 = a[0]; this.out = a[1]; this.cached = a[0].add(0xc0).readU8() === 1;
    if (!this.cached) st[this.threadId] = { k: [], g: [], d0: null }; },
  onLeave() { if (this.cached) return; const s = st[this.threadId]; delete st[this.threadId];
    let cid = null; try { cid = this.p1.readPointer().add(0x10).readU32(); } catch (e) {}
    let c3080 = null; try { c3080 = this.p1.readPointer().add(0x3080).readS64() / 1e5; } catch (e) {}
    rows.push(['D', cid, this.p1.add(0xa8).readS64() / 1e5, c3080, s.k, s.d0, s.g, this.out.readS64() / F]); } });
Interceptor.attach(base.add(0x7e982d0), {
  onEnter(a) { this.s = st[this.threadId]; if (this.s) { this.o = a[1]; this.x = a[2]; this.kind = a[0].add(0x80).readU8(); } },
  onLeave() { if (this.s) this.s.k.push([this.kind, this.x.toInt32 ? Number(this.x) / F : 0, this.o.readS64() / F]); } });
Interceptor.attach(base.add(0x7fa2670), {
  onEnter(a) { this.s = st[this.threadId]; if (this.s) { this.o = a[0]; this.s.g = [Number(a[2]) / F, Number(a[4]) / 1e5]; } },
  onLeave() { if (this.s) this.s.d0 = this.o.readS64() / F; } });
Interceptor.attach(base.add(0x819b1a0), {
  onEnter(a) { this.s = st[this.threadId]; if (this.s) { this.o = a[0]; this.x = Number(a[1]) / F; this.r = Number(a[2]) / F; } },
  onLeave() { if (this.s) this.s.k.push(['P', this.x, this.r, this.o.readS64() / F]); } });
