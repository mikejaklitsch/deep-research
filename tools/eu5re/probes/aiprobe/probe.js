// EU5 1.4.9: records what the AI building profit checks read, per scored building candidate.
const base = Process.getModuleByName('eu5.exe').base;
const RVA = { scorer: 0x7ec6750, lists: 0x4a13150, goodsLists: 0x4a186e0,
              margin: 0xfb7f418, profit: 0xfb7f420, missing: 0xfb7f430 };
function str(p) {
  try {
    const tag = p.add(15).readU8();
    if (tag & 0x80) return p.readPointer().readUtf8String(p.add(8).readU32());
    return p.readUtf8String(tag & 0x0f);
  } catch (e) { return null; }
}
function goodsKey(g) {
  for (const off of [0x18, 0x10, 0x20, 0x8, 0x28]) {
    const s = str(g.add(off));
    if (s && /^[a-z_]{2,40}$/.test(s)) return s;
  }
  return 'unknown@' + g;
}
const defs = { margin: base.add(RVA.margin).readS64().toString(), profit: base.add(RVA.profit).readS64().toString(),
               missing: base.add(RVA.missing).readS64().toString() };
const cur = {};          // thread id -> current candidate
const byKey = {};        // building key -> stats
const goods = {};        // goods key -> +0x410 value
let rows = 0;
function readList(lp) {
  const out = [];
  try {
    const arr = lp.readPointer(); const n = lp.add(0xc).readS32();
    for (let i = 0; i < n && i < 64; i++) {
      const g = arr.add(16 * i).readPointer();
      const k = goodsKey(g); const m = g.add(0x410).readS64().toString();
      goods[k] = m; out.push([k, m]);
    }
  } catch (e) { }
  return out;
}
Interceptor.attach(base.add(RVA.scorer), {
  onEnter(args) {
    const bt = args[4];
    const c = { bt: bt, key: str(bt.add(0x18)), d94: bt.add(0xd94).readU8(), d95: bt.add(0xd95).readU8() };
    cur[this.threadId] = c; this.c = c;
  },
  onLeave() {
    const c = this.c; delete cur[this.threadId];
    if (!c.key) return;
    const s = byKey[c.key] || (byKey[c.key] = { d94: c.d94, d95: c.d95, n: 0, lists: 0, outA: {}, outB: {}, samples: [] });
    s.n++; rows++;
    if (c.profit !== undefined) {
      s.lists++;
      if (s.samples.length < 400) s.samples.push([c.profit, c.margin, c.markerA ? 1 : 0]);
    }
  }
});
Interceptor.attach(base.add(RVA.lists), {
  onEnter(args) { this.c = cur[this.threadId]; this.pp = args[0]; this.mp = args[5]; },
  onLeave() {
    const c = this.c; if (!c || c.profit !== undefined) return;
    try { c.profit = this.pp.readS64().toString(); c.margin = this.mp.readS64().toString(); } catch (e) { }
  }
});
Interceptor.attach(base.add(RVA.goodsLists), {
  onEnter(args) { this.c = cur[this.threadId]; this.a = args[3]; this.b = args[4]; },
  onLeave() {
    const c = this.c; if (!c || c.listsRead) return; c.listsRead = true;
    const A = readList(this.a), B = readList(this.b);
    c.markerA = A.some(x => x[1] !== '0');
    const s = byKey[c.key] || (byKey[c.key] = { d94: c.d94, d95: c.d95, n: 0, lists: 0, outA: {}, outB: {}, samples: [] });
    for (const x of A) s.outA[x[0]] = x[1];
    for (const x of B) s.outB[x[0]] = x[1];
  }
});
rpc.exports = { dump() { return { defs: defs, rows: rows, byKey: byKey, goods: goods }; } };
