const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
let dumps = []; let calls = 0;
function q(p, n) { const o = []; for (let i = 0; i < n; i++) { try { o.push(p.add(8 * i).readU64().toString(16)); } catch (e) { o.push('x'); } } return o; }
Interceptor.attach(base.add(0x7ee9cb0), {
  onEnter(args) { this.a = args[1]; calls++; },
  onLeave() { if (dumps.length >= 6) return; try { if (this.a.add(0xc).readS32() <= 0) return; } catch (e) { return; } const a = this.a; const d = { hdr: q(a, 4) };
    try { const data = a.readPointer(); const n = a.add(0xc).readS32(); d.n = n; d.e = [];
      for (let i = 0; i < Math.min(n, 3); i++) { const e = data.add(0x290 * i); d.e.push(q(e, 0x52));
        // follow pointer-looking qwords one level
      } } catch (e) { d.err = String(e); }
    dumps.push(d); }
});
let prov=null;
Interceptor.attach(base.add(0x4a186e0), { onEnter(args) { this.l = args[3]; }, onLeave() { if (prov) return; try { const arr = this.l.readPointer(), n = this.l.add(0xc).readS32(); for (let i = 0; i < n; i++) { const g = arr.add(16 * i).readPointer(); if (str(g.add(0x18)) === 'provisions') prov = g; } } catch (e) {} } });
rpc.exports = { setp(v) { if (!prov) return 'none'; prov.add(0x410).writeS64(v); return 'ok'; }, info() { return { calls: calls, dumps: dumps }; } };
