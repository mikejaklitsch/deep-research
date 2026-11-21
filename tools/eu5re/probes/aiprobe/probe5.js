const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const slots = {}; let armed = false; const pcs = {}; let adds = 0;
Interceptor.attach(base.add(0x7eea400), function () {
  adds++;
  const g = this.context.rbp.add(0x69c0).readPointer(); const k = str(g.add(0x18));
  const a = this.context.rax.toString();
  if (k === 'provisions' || k === 'lumber') slots[a] = k;
});
Process.setExceptionHandler(d => {
  if (!armed) return false;
  if (d.type === 'single-step' || d.type === 'breakpoint') { const r = d.context.pc.sub(base).toString(16); pcs[r] = (pcs[r] || 0) + 1; return true; }
  return false;
});
rpc.exports = {
  info() { return { adds: adds, slots: slots, pcs: pcs }; },
  arm() { const a = Object.keys(slots).slice(0, 4); armed = true; let n = 0;
    for (const t of Process.enumerateThreads()) { a.forEach((s, i) => { try { t.setHardwareWatchpoint(i, ptr(s), 8, 'r'); n++; } catch (e) {} }); }
    return 'armed ' + a.length + ' slots, ' + n; },
  disarm() { for (const t of Process.enumerateThreads()) for (let i = 0; i < 4; i++) { try { t.unsetHardwareWatchpoint(i); } catch (e) {} } return 'off'; }
};
