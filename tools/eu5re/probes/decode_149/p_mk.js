const base = Process.getModuleByName('eu5.exe').base;
const mget = new NativeFunction(base.add(0x562e0), 'pointer', ['pointer']);
const rows = []; const seen = {};
setInterval(() => { if (rows.length) send({ rows: rows.splice(0) }); }, 2000);
Interceptor.attach(base.add(0x7ee9cb0), { onEnter(a) {
  const c = a[0].readPointer(); const id = c.add(0x10).readU32();
  const p = c.add(0x45f0).readPointer(), n = c.add(0x45fc).readS32(); const m = [];
  for (let i = 0; i < n && i < 200; i++) m.push(mget(p.add(4 * i)).toString());
  const k = id + ':' + m.join(','); if (seen[k]) return; seen[k] = 1; rows.push(['M', id, m]); } });
