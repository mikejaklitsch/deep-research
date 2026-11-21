const base = Process.getModuleByName('eu5.exe').base;
const A = { thr: 0x14fb7f430, early: 0x14fb7f6b0, pm: 0x14fb7f418, pt: 0x14fb7f420, osf: 0x14fb7f440, ost: 0x14fb7f438 };
const out = {};
for (const [k, a] of Object.entries(A)) out[k] = base.add(a - 0x140000000).readS64().toString();
send({ rows: [out] });
