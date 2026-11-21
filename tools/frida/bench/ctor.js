const base = Process.getModuleByName('eu5.exe').base;
let rec = {}; let hooks = [];
function nm(a){ const m=Process.findModuleByAddress(a); return m? (m.name==='eu5.exe'?'':m.name+'!')+'0x'+a.sub(m.base).toString(16) : a.toString(); }
rpc.exports = {
  arm(rvas) {
    for (const r of rvas) {
      rec[r] = {n:0, stacks:{}};
      hooks.push(Interceptor.attach(base.add(ptr(r)), { onEnter() {
        const e = rec[r]; e.n++;
        if (e.n <= 400 || e.n % 500 === 0) {
          const k = Thread.backtrace(this.context, Backtracer.FUZZY).slice(0, 40).map(nm).join(' < ');
          e.stacks[k] = (e.stacks[k]||0)+1;
        }
      }}));
    }
    return 'armed';
  },
  reset(){ for (const k in rec) rec[k]={n:0,stacks:{}}; return 'ok'; },
  read(){ return rec; },
  disarm(){ hooks.forEach(h=>h.detach()); hooks=[]; return 'off'; }
};
