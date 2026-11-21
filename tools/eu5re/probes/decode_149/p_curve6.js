// Callback curves (kind 6) in FUN_147e97210 (1.4.9): the callback address, its first 8 capture qwords, x and the
// result. onEnter hooks only.
const base = Process.getModuleByName('eu5.exe').base;
const S = v => v.toString(); const cur = {}; let rows = []; const seen = {}; let n = 0;
Interceptor.attach(base.add(0x7e9788c), { onEnter() { const x = this.context; const o = x.rdi.add(0x38).readPointer();
  if (o.isNull()) return; const fn = o.readPointer().add(0x10).readPointer().sub(base).toString(16);
  const caps = []; for (let i = 1; i < 8; i++) { try { caps.push(S(o.add(8 * i).readS64())); } catch (e) { caps.push('?'); } }
  cur[this.threadId] = { fn, caps, x: S(x.r8), out: x.rsi }; } });
Interceptor.attach(base.add(0x7e978aa), { onEnter() { const c = cur[this.threadId]; delete cur[this.threadId]; if (!c) return;
  seen[c.fn] = (seen[c.fn] || 0) + 1; if (seen[c.fn] > 20000) return;
  rows.push({ fn: c.fn, caps: c.caps, x: c.x, y: S(c.out.readS64()) }); if (rows.length >= 500) { send({ rows }); rows = []; } } });
setInterval(() => { if (rows.length) { send({ rows }); rows = []; } }, 5000);
