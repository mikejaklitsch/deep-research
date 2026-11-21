# Strings referenced by functions (and their direct callees) given by RVA. Uses the kit's xref index.
import os,sys,re
os.environ['EU5_EXE_TAG']='146'
sys.path.insert(0,os.path.expanduser('~/pp_ai_run/re'))
import xref
ins,target=xref.load_index(); fb,fe=xref.functions()
import numpy as np
order=np.argsort(ins); ins_s=ins[order]; tgt_s=target[order]
def cstr(rva):
    try: o=xref.rva2off(int(rva))
    except Exception: return None
    if o is None: return None
    b=xref.data[o:o+120]; e=b.find(b'\0')
    if e<3: return None
    s=b[:e]
    return s.decode() if re.fullmatch(rb'[\x20-\x7e]+',s) else None
def frange(rva):
    i=np.searchsorted(fb,rva,side='right')-1
    return int(fb[i]),int(fe[i])
for a in sys.argv[1:]:
    a=int(a,16); b,e=frange(a)
    lo=np.searchsorted(ins_s,b); hi=np.searchsorted(ins_s,e)
    ss=[]
    for t in tgt_s[lo:hi]:
        s=cstr(t)
        if s and s not in ss: ss.append(s)
    print(f"{a:#x} [{b:#x}-{e:#x}, {e-b} bytes]: {ss[:25]}")
