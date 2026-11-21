# Frida-timed system benchmark: run time = console command time - description pass - trivial-command overhead.
import json,os,re,math,subprocess,sys,time,statistics
B=sys.argv[1]; W='/mnt/c/Users/Mjaklitsch/AppData/Local/Temp/sul_frida'; WIN=r'C:\Users\Mjaklitsch\AppData\Local\Temp\sul_frida'
meta=json.load(open(os.path.join(B,'meta.json'))); DUE=173.24/1609
# last night's per-run ms (console, description included): only used to size repeat counts
PRIOR={'visit_urbanization':1503,'visit_census':964,'visit_reconcile':474,'provisions_month':6.3,'projection':5.6,'visit_literacy':62.7,
 'war_momentum':5.2,'market_attraction':4.5,'daily_scan':0.148,'visit_epbm_pricing':45.5,'slider_fill':3.3,'global_misc':3.3,'minting_country':22.5,
 'slider_country':12.7,'visit_ceilings':14.7,'frontage_monthly':1.2,'epbm_charge':8.7,'valve':10.1,'market_pulse':0.56,'capital_fort':0.47,
 'epbm_foreign':1.75,'heir_spare':0.076}
def body_of(name):
    s=open(os.path.join(B,name+'.txt')).read().strip()
    m=re.match(r'while = \{\s*count = \d+\s*(.*)\}\s*$',s,re.S)
    return m.group(1).strip() if m else s
def write(name,count):
    body=body_of(name); outer=max(1,math.ceil(count/1000)); inner=math.ceil(count/outer)
    txt=body if count==1 else 'while = { count = %d %s }'%(inner,body)
    if outer>1: txt='while = { count = %d %s }'%(outer,txt)
    p=os.path.join(B,name+'_f.txt'); open(p,'w').write(txt+'\n'); return p,(inner*outer if count>1 else 1)
proc=subprocess.Popen(['cmd.exe','/c',r'C:\Python312\python.exe',WIN+r'\count.py','0xef21e0,0x97c5c60',WIN+r'\b_',WIN+r'\bench4.json','timer.js'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
time.sleep(6)
plan=[]
names=sys.argv[2:] or list(PRIOR)
for rep in range(3): plan.append(('empty',1,f'empty{rep}'))
for n in names:
    c=max(1,min(20000,math.ceil(1000/PRIOR[n]))); plan.append((n,c,n))
for tag in ('emptyA','emptyB'): plan.append(('empty',1,tag))
counts={}
for name,c,tag in plan:
    p,real=write(name,c); counts[tag]=(name,real)
    open(os.path.join(W,'b_start_'+tag),'w').close(); time.sleep(1)
    r=subprocess.run(['pdx-game','effect','--timeout','900',p],capture_output=True,text=True)
    bad=[l for l in (r.stdout+r.stderr).splitlines() if 'rror' in l or 'nknown' in l or 'timeout' in l]
    open(os.path.join(W,'b_stop_'+tag),'w').close(); time.sleep(1.2)
    print(f'{tag:20s} count {real:6d} {bad[0][:100] if bad else ""}',flush=True)
open(os.path.join(W,'b_done'),'w').close(); proc.wait()
json.dump(counts,open(os.path.join(B,'bench4_counts.json'),'w'))
