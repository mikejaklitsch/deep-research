// Inclusive wall time (ms, high resolution) spent inside each hooked function, outermost calls only.
const base = Process.getModuleByName('eu5.exe').base;
const now = new NativeFunction(Module.getGlobalExportByName('QueryPerformanceCounter'), 'int', ['pointer']);
const freqF = new NativeFunction(Module.getGlobalExportByName('QueryPerformanceFrequency'), 'int', ['pointer']);
const buf = Memory.alloc(8); freqF(buf); const freq = buf.readU64().toNumber();
function qpc(){ now(buf); return buf.readU64().toNumber(); }
let rec = {}, depth = {}, hooks = [];
rpc.exports = {
  arm(rvas){ for (const r of rvas){ rec[r]={n:0,ms:0,calls:[]}; depth[r]=0;
    hooks.push(Interceptor.attach(base.add(ptr(r)), {
      onEnter(){ if (depth[r]++ === 0) this.t = qpc(); },
      onLeave(){ if (--depth[r] === 0){ const d=(qpc()-this.t)*1000/freq; rec[r].n++; rec[r].ms += d; rec[r].calls.push(d); } } })); }
    return 'armed'; },
  reset(){ for (const k in rec) rec[k]={n:0,ms:0,calls:[]}; return 'ok'; },
  read(){ return rec; },
  disarm(){ hooks.forEach(h=>h.detach()); hooks=[]; return 'off'; }
};
