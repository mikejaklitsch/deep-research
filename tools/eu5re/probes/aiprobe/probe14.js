const base = Process.getModuleByName('eu5.exe').base;
function str(p) { try { const t = p.add(15).readU8();
  if (t & 0x80) { const n = p.add(8).readU32(); if (n > 80) return null; return p.readPointer().readUtf8String(n); }
  return p.readUtf8String(t & 0x0f); } catch (e) { return null; } }
const inside = {}; let calls = 0, passes = 0, toolsPtr = null;
Interceptor.attach(base.add(0x80b8e60), { onEnter() { inside[this.threadId] = 1; calls++; }, onLeave() { delete inside[this.threadId]; } });
const site = base.add(0x80babbb);
Interceptor.attach(base.add(0x3255c80), { onEnter() { if (inside[this.threadId] && this.returnAddress.equals(site)) passes++; } });
Interceptor.attach(base.add(0x4a186e0), { onEnter(args) { this.l = args[3]; }, onLeave() { if (toolsPtr) return; try { const arr = this.l.readPointer(), n = this.l.add(0xc).readS32(); for (let i = 0; i < n; i++) { const g = arr.add(16 * i).readPointer(); if (str(g.add(0x18)) === 'tools') toolsPtr = g; } } catch (e) {} } });
rpc.exports = { info() { return { calls: calls, passes: passes, tools: toolsPtr ? toolsPtr.add(0x410).readS64().toString() : null }; },
  reset() { calls = 0; passes = 0; return 'r'; }, settools(v) { if (!toolsPtr) return 'none'; toolsPtr.add(0x410).writeS64(v); return 'ok'; } };
