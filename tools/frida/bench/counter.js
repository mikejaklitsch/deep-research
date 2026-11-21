// Counts calls per thread for the given eu5.exe RVAs, with inclusive time per call.
const base = Process.getModuleByName('eu5.exe').base;
const counts = {};
let hooks = [];
rpc.exports = {
  arm(rvas) {
    for (const r of rvas) {
      counts[r] = {};
      const key = r;
      hooks.push(Interceptor.attach(base.add(ptr(r)), {
        onEnter() { this.t = Date.now(); },
        onLeave() {
          const tid = Process.getCurrentThreadId();
          const c = counts[key][tid] || (counts[key][tid] = [0, 0]);
          c[0]++; c[1] += Date.now() - this.t;
        }
      }));
    }
    return 'armed ' + rvas.length;
  },
  reset() { for (const k in counts) counts[k] = {}; return 'ok'; },
  read() { return counts; },
  disarm() { hooks.forEach(h => h.detach()); hooks = []; return 'off'; }
};
