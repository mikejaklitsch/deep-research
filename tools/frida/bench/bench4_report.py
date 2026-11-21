import json,os,sys,statistics
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from prof_systems import load
B=sys.argv[1]; prof=load(sys.argv[2])
meta=json.load(open(os.path.join(B,'meta.json'))); counts=json.load(open(os.path.join(B,'bench4_counts.json')))
r=json.load(open('/mnt/c/Users/Mjaklitsch/AppData/Local/Temp/sul_frida/bench4.json'))
DUE=173.24/1609
def parts(tag):
    c=r[tag]; tot=max(c['0x97c5c60']['calls'] or [0]); desc=sum(c['0xef21e0']['calls'] or [0]); return tot,desc
base=statistics.median(parts(t)[0] for t in counts if t.startswith('empty'))
print(f"trivial command overhead {base:.0f} ms (empties: {', '.join(f'{parts(t)[0]:.0f}' for t in counts if t.startswith('empty'))})\n")
rows=[]
for tag,(name,n) in counts.items():
    if name=='empty': continue
    tot,desc=parts(tag); f=meta[name]['factor']; f=DUE if f=='DUE' else f
    run=(tot-desc-base)/n*f; d=desc/n*f
    rows.append((run,d,prof.get(name,0),meta[name]['system'],n))
rows.sort(key=lambda x:-x[0])
print(f"{'run ms/mo':>9} {'describe':>9} {'profiler':>9} {'prof/run':>8}  system (repeat count)")
for run,d,p,s,n in rows:
    ratio=f"{p/run:6.1f}x" if run>0.05 else "   n/a"
    print(f"{run:9.1f} {d:9.1f} {p:9.1f} {ratio:>8}  {s} ({n})")
print(f"{sum(x[0] for x in rows):9.1f} {sum(x[1] for x in rows):9.1f} {sum(x[2] for x in rows):9.1f}           total")
