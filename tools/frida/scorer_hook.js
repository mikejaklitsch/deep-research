// Frida agent: logs the engine's own utility breakdown for every building candidate the AI scores.
// The scorer writes its "ai_debug" breakdown into argument 9 (a 16-byte engine string) only when the
// ai_debug flag is set and argument 9 is not null. The AI path passes null, so the hook passes a
// zeroed string, reads it after the call and frees it with the engine's string destructor.
// GameStateTick.ForceSerial keeps scoring on one thread: a breakdown built on many threads crashed
// the game in 1.3.11 (Jan's rulebook, 2.4f).
// Addresses are RVAs in the EU5 1.4.0 and 1.4.9 eu5.exe (tools/ai_build_sim/README.md: how to find them again).

// RVAs per exe, picked by the module size. 1.4.9: scorer FUN_147ec6750; ai_debug and ForceSerial are the globals
// registered with the strings "ai_debug" and "GameStateTick.ForceSerial"; strings are freed with the engine free
// (FUN_14b053990) when the tag byte has 0x80 and not 0x40. Rank and road scorers are not mapped for 1.4.9 yet.
const VERSIONS = {
  '1.4.0': { scorer: 0x5671100, rankScorer: 0x5677470, roadScorer: 0x567ac70, aiDebug: 0x8c12c9c,
             forceSerial: 0x8c12c4d, stringDtor: 0x6b2a30 },
  '1.4.9': { size: 0x105b6000, scorer: 0x7ec6750, aiDebug: 0xfc20300, forceSerial: 0xfb7e5ae, free: 0xb053990 },
};
const MODULE = Process.getModuleByName('eu5.exe');
const VERSION = Object.keys(VERSIONS).find(v => VERSIONS[v].size === MODULE.size) || '1.4.0';
const RVA = VERSIONS[VERSION];

const base = MODULE.base;
const engineFree = RVA.free ? new NativeFunction(base.add(RVA.free), 'void', ['pointer']) : null;
const engineDtor = RVA.stringDtor ? new NativeFunction(base.add(RVA.stringDtor), 'void', ['pointer']) : null;
function dtor(p) {
  if (engineDtor) { engineDtor(p); return; }
  const tag = p.add(15).readU8();
  if ((tag & 0x80) && !(tag & 0x40) && !p.readPointer().isNull()) engineFree(p.readPointer());
}
let rows = [];
let total = 0;
let dumpArgs = 0;
let enabled = false;

function readEngineString(p) {
  const tag = p.add(15).readU8();
  if (tag & 0x80) {
    const len = p.add(8).readU32();
    return p.readPointer().readUtf8String(len);
  }
  return p.readUtf8String(tag & 0x0f);
}

function hexdumpQwords(p, n) {
  const out = [];
  try {
    for (let i = 0; i < n; i++) out.push(p.add(8 * i).readU64().toString(16));
  } catch (e) {
    out.push('unreadable');
  }
  return out;
}

// kind: tooltip slot as an offset from rsp at entry (argument n is at 8 * n), and the identity reader
const SCORERS = [
  { kind: 'building', rva: RVA.scorer, slot: 0x48 },
  { kind: 'rank', rva: RVA.rankScorer, slot: 0x28 },
  { kind: 'road', rva: RVA.roadScorer, slot: 0x40 },
].filter(sc => sc.rva);

// Building scorer: argument 4 is the location (id at +0x20), argument 5 the building type (key: an
// engine string at +0x18).
function buildingIdentity(args, sp) {
  const id = {};
  try { id.loc = args[3].add(0x20).readU32(); } catch (e) { }
  try { id.key = readEngineString(sp.add(0x28).readPointer().add(0x18)); } catch (e) { }
  return id;
}

for (const sc of SCORERS) {
  Interceptor.attach(base.add(sc.rva), {
    onEnter(args) {
      if (!enabled) return;
      const sp = this.context.rsp;
      const slot = sp.add(sc.slot);
      if (!slot.readPointer().isNull()) return;
      const buf = Memory.alloc(16);
      buf.writeByteArray(new Array(16).fill(0));
      slot.writePointer(buf);
      this.buf = buf;
      this.slot = slot;
      this.out = args[1];
      this.id = sc.kind === 'building' ? buildingIdentity(args, sp) : {};
      if (dumpArgs > 0 && sc.kind !== 'building') {
        const raw = { a1: args[0].toString(), a2: args[1].toString(), a3: args[2].toString(), a4: args[3].toString() };
        for (let n = 5; n <= 10; n++) raw['a' + n] = sp.add(8 * n).readPointer().toString();
        for (const k of Object.keys(raw)) {
          const p = ptr(raw[k]);
          if (!p.isNull() && p.compare(ptr(0x10000)) > 0) raw[k + '_q'] = hexdumpQwords(p, 6);
        }
        this.raw = raw;
      }
    },
    onLeave(retval) {
      if (!this.buf) return;
      let text = '';
      try { text = readEngineString(this.buf); } catch (e) { text = 'READ_ERROR ' + e; }
      const row = { k: sc.kind, t: text, r: retval.toString() };
      if (sc.kind === 'building') { row.u = this.out.readS64().toString(); row.key = this.id.key; row.loc = this.id.loc; }
      if (this.raw) { row.raw = this.raw; dumpArgs--; }
      dtor(this.buf);
      this.slot.writePointer(ptr(0));
      rows.push(row);
      total++;
      if (rows.length >= 500) { send({ rows }); rows = []; }
    },
  });
}

rpc.exports = {
  start(nDump) {
    base.add(RVA.forceSerial).writeU8(1);
    base.add(RVA.aiDebug).writeU8(1);
    dumpArgs = nDump || 0;
    enabled = true;
    return 'started';
  },
  stop() {
    enabled = false;
    base.add(RVA.aiDebug).writeU8(0);
    base.add(RVA.forceSerial).writeU8(0);
    if (rows.length) { send({ rows }); rows = []; }
    return total;
  },
  flush() {
    if (rows.length) { send({ rows }); rows = []; }
    return total;
  },
  // Read a null-terminated string at an address (to resolve names inside the same session)
  readCString(addr) { return ptr(addr).readUtf8String(); },
  readQwords(addr, n) { return hexdumpQwords(ptr(addr), n); },
  version() { return VERSION; },
};
