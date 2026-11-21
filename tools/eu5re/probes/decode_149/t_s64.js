function s64(p) { const u = uint64(p.toString());
  if (u.compare(uint64('0x8000000000000000')) >= 0) return -uint64('0xffffffffffffffff').sub(u).add(1).toNumber();
  return u.toNumber(); }
send({ rows: [[s64(ptr('0xfffffffffffffffe')), s64(ptr('0x10')), s64(ptr('0xfffffff6c0000000')) / 1073741824]] });
