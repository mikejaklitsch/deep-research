const base = Process.getModuleByName('eu5.exe').base;
const pcs = {}; let armed = 0; let watched = [];
Process.setExceptionHandler(d => {
  if (!armed) return false;
  if (d.type === 'single-step' || d.type === 'breakpoint') { const r = d.context.pc.sub(base).toString(16); pcs[r] = (pcs[r] || 0) + 1; return true; }
  return false;
});
function arm(addrs) { let n = 0; for (const t of Process.enumerateThreads()) addrs.forEach((a, i) => { try { t.setHardwareWatchpoint(i, a, 8, 'r'); n++; } catch (e) {} }); armed = 1; return n; }
Interceptor.attach(base.add(0x7ee9cb0), {
  onEnter(args) { this.a = args[1]; },
  onLeave() { if (armed) return; try { const n = this.a.add(0xc).readS32(); if (n <= 0) return;
      const e = this.a.readPointer(); const v = e.add(0x30); const addrs = [];
      for (let i = 0; i < 75 && addrs.length < 2; i++) { if (!v.add(8 * i).readU64().equals(0)) addrs.push(v.add(8 * i)); }
      if (!addrs.length) return; watched = addrs.map(String); send({ armedThreads: arm(addrs), watched: watched }); } catch (e) {} }
});
rpc.exports = { info() { return { watched: watched, pcs: pcs }; },
  off() { for (const t of Process.enumerateThreads()) for (let i = 0; i < 4; i++) { try { t.unsetHardwareWatchpoint(i); } catch (e) {} } armed = 2; return 'off'; } };
