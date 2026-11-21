const base = Process.getModuleByName('eu5.exe').base;
let e = 0, l = 0, th = {};
Interceptor.attach(base.add(0x7ec6750), { onEnter() { e++; th[this.threadId] = 1; }, onLeave() { l++; } });
setInterval(() => { send({ rows: [[e, l, Object.keys(th).length, base.add(0xfc20300).readU8(), base.add(0xfb7e5ae).readU8()]] }); }, 3000);
