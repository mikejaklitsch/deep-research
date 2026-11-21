const base = Process.getModuleByName('eu5.exe').base;
const mult = {};
Interceptor.attach(base.add(0x7ed4a70), {
  onEnter(args) { this.p = args[0]; },
  onLeave() { try { if (this.p.add(0xc88).readU8() !== 1) return; const k = this.p.toString(); mult[k] = this.p.add(0xc80).readS64().toNumber() / 1073741824; } catch (e) {} }
});
rpc.exports = { info() { return mult; } };
