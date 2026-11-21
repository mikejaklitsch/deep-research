const base = Process.getModuleByName('eu5.exe').base;
const callers = {}; let n = 0;
Interceptor.attach(base.add(0x80b8e60), {
  onEnter() { n++; const bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 4).map(a => a.sub(base).toString(16)).join('<'); callers[bt] = (callers[bt] || 0) + 1; }
});
rpc.exports = { info() { return { n: n, callers: callers }; } };
