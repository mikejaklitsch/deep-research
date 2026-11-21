// Plain Interceptor hook. Placeholders (rekit.frida.render): ADDRESS is a JS expression for the function
// (module_addr / export_addr), NAME labels the rows, NARGS is how many integer args to record, BATCH is rows per send.
// rpc: dump() returns and clears pending rows, count() returns the call count.
const target = {{ADDRESS}};
const NARGS = {{NARGS}};
let rows = [], calls = 0;

function flush() {
  if (rows.length) { send({ rows: rows }); rows = []; }
}

Interceptor.attach(target, {
  onEnter(args) {
    calls++;
    const a = [];
    for (let i = 0; i < NARGS; i++) a.push(args[i].toString());
    this.row = { fn: "{{NAME}}", tid: this.threadId, args: a };
  },
  onLeave(ret) {
    this.row.ret = ret.toString();
    rows.push(this.row);
    if (rows.length >= {{BATCH}}) flush();
  }
});

rpc.exports = {
  dump() { const r = rows; rows = []; return r; },
  count() { return calls; },
  flush() { flush(); return calls; }
};
