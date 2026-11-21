# Lists every scripted effect/trigger call that receives a local_var: or var: argument
# whose name some change_local_variable / change_variable also changes.
import os,sys,collections
import pdx_utilities.script_parser as sp
ROOT=sys.argv[1]
files=[]
for top in ('in_game','main_menu'):
    for d,_,fs in os.walk(os.path.join(ROOT,top)):
        files+= [os.path.join(d,f) for f in fs if f.endswith('.txt')]
def load(p):
    t=open(p,encoding='utf-8-sig',errors='replace').read()
    try: return sp.parse(sp.tokenize(t),t,strict=False)
    except Exception as e: return []
asts={p:load(p) for p in files}
callables=set()
for p,a in asts.items():
    if '/scripted_effects/' in p or '/scripted_triggers/' in p:
        for n in a:
            if isinstance(n,dict) and isinstance(n.get('val'),list): callables.add(n['key'])
changed_local=collections.defaultdict(set); changed_var=collections.defaultdict(set)
passes=[]
def walk(nodes,p,top):
    for n in nodes:
        if not isinstance(n,dict): continue
        k,v=n.get('key'),n.get('val')
        if isinstance(v,list):
            if k in ('change_local_variable','change_variable'):
                nm=next((c['val'] for c in v if isinstance(c,dict) and c.get('key')=='name' and isinstance(c.get('val'),str)),None)
                if nm: (changed_local if k=='change_local_variable' else changed_var)[nm].add((p,top))
            elif k in callables:
                for c in v:
                    if isinstance(c,dict) and isinstance(c.get('val'),str) and c['val'].startswith(('local_var:','var:')):
                        passes.append((k,c['key'],c['val'],p,top))
            walk(v,p,top)
for p,a in asts.items():
    for n in a:
        if isinstance(n,dict): walk(n['val'] if isinstance(n.get('val'),list) else [],p,n.get('key'))
rel=lambda p: os.path.relpath(p,ROOT)
print(f"{len(callables)} scripted effects/triggers, {len(passes)} calls pass local_var:/var: arguments")
for kind,store,prefix in (('LOCAL',changed_local,'local_var:'),('VAR',changed_var,'var:')):
    hits=[x for x in passes if x[2].startswith(prefix) and x[2][len(prefix):] in store]
    print(f"\n== {kind}: {len(hits)} calls pass a {prefix} that change_* also changes")
    for k,param,arg,p,top in sorted(hits,key=lambda x:(x[3],x[4])):
        nm=arg[len(prefix):]; same=any(t==top and q==p for q,t in store[nm])
        where=sorted({f"{rel(q)}:{t}" for q,t in store[nm]})
        print(f"  {'SAME-DEF ' if same else 'other-def'} {rel(p)} in {top}: {k} {param} = {arg}   changed in: {', '.join(where[:3])}{' ...' if len(where)>3 else ''}")
