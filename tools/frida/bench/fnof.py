import os,sys
os.environ['EU5_EXE_TAG']='146'; sys.path.insert(0,os.path.expanduser('~/pp_ai_run/re'))
import xref
fb,fe=xref.functions()
for a in sys.argv[1:]:
    f=xref.func_of(int(a,16),fb,fe); print(a,'in function',hex(f[0]) if f else None)
