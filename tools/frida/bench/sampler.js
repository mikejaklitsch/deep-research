// Stack sampler: snapshots every thread's stack at a fixed interval and counts stacks per thread.
const cache = new Map();
function name(addr) {
  const k = addr.toString();
  let v = cache.get(k);
  if (v === undefined) {
    const m = Process.findModuleByAddress(addr);
    v = m ? m.name + '+0x' + addr.sub(m.base).toString(16) : k;
    cache.set(k, v);
  }
  return v;
}
rpc.exports = {
  sample(seconds, intervalMs, depth) {
    const end = Date.now() + seconds * 1000;
    const perThread = {};
    let rounds = 0;
    const self = Process.getCurrentThreadId();
    while (Date.now() < end) {
      for (const t of Process.enumerateThreads()) {
        if (t.id === self) continue;
        let frames;
        try { frames = Thread.backtrace(t.context, Backtracer.ACCURATE).slice(0, depth); } catch (e) { frames = []; }
        const key = [name(t.context.pc)].concat(frames.map(name)).join(' < ');
        const th = perThread[t.id] || (perThread[t.id] = {});
        th[key] = (th[key] || 0) + 1;
      }
      rounds++;
      Thread.sleep(intervalMs / 1000);
    }
    return { rounds, perThread };
  }
};
