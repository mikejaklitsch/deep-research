const base = Process.getModuleByName('eu5.exe').base;
const res = ['base ' + base]; let p = ptr('0x7ff629e1a3e8'); const end = p.add(0x30);
while (p.compare(end) < 0) { let i; try { i = Instruction.parse(p); } catch (e) { p = p.add(1); continue; }
  res.push(p.sub(base).toString(16) + ' ' + i.toString()); p = i.next; }
send(res.join('\n'));
