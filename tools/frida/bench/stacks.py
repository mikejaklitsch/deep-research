import json,sys,collections,bisect,struct
import numpy as np, pefile
EXE='/mnt/d/Program Files (x86)/Steam/steamapps/common/Europa Universalis V/binaries/eu5.exe'
pe=pefile.PE(EXE,fast_load=True); data=open(EXE,'rb').read()
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]; off=pe.get_offset_from_rva(d.VirtualAddress)
pd=np.frombuffer(data,dtype='<u4',count=d.Size//4,offset=off).reshape(-1,3)
starts=pd[:,0]; ends=pd[:,1]
def func(rva):
    i=np.searchsorted(starts,rva,side='right')-1
    if i>=0 and rva<ends[i]:
        # follow chained unwind info to the primary function start
        return int(starts[i])
    return None
def norm(fr):
    if fr.startswith('eu5.exe+0x'):
        rva=int(fr[10:],16); f=func(rva); return f'eu5!{f:#x}' if f is not None else f'eu5?{rva:#x}'
    return fr.split('+')[0]
def load(p):
    r=json.load(open(p)); return r
def busy(r):
    # per thread: samples whose leaf is not a wait/sleep in ntdll/kernel
    out={}
    for tid,st in r['perThread'].items():
        n=sum(c for k,c in st.items() if not k.split(' < ')[0].startswith(('ntdll','win32u','KERNELBASE','kernel32')))
        out[tid]=n
    return out
A=load(sys.argv[1]); B=load(sys.argv[2])
ba,bb=busy(A),busy(B)
print('busiest threads slow:',sorted(ba.items(),key=lambda x:-x[1])[:5])
print('busiest threads fast:',sorted(bb.items(),key=lambda x:-x[1])[:5])
def agg(r,tids,depth):
    leaf=collections.Counter(); incl=collections.Counter(); n=0
    for tid in tids:
        for k,c in r['perThread'].get(tid,{}).items():
            fr=[norm(x) for x in k.split(' < ')]
            if fr[0].startswith(('ntdll','win32u','KERNELBASE','kernel32')) and len(fr)>1 and not any(x.startswith('eu5') for x in fr[:3]): continue
            n+=c; leaf[fr[0]]+=c
            for f in set(fr[:depth]): incl[f]+=c
    return n,leaf,incl
tids=sys.argv[3].split(',') if len(sys.argv)>3 else None
if not tids:
    tids=[sorted(ba.items(),key=lambda x:-x[1])[0][0]]
na,la,ia=agg(A,tids,25); nb,lb,ib=agg(B,tids,25)
print(f'\nthread(s) {tids}: busy samples slow {na}, fast {nb}')
print('\nLEAF functions, slow minus fast:')
for f,c in sorted(la.items(),key=lambda x:-(x[1]-lb.get(x[0],0)))[:25]: print(f'  {c:4d} {lb.get(f,0):4d}  {f}')
print('\nINCLUSIVE (on stack), slow minus fast:')
for f,c in sorted(ia.items(),key=lambda x:-(x[1]-ib.get(x[0],0)))[:40]: print(f'  {c:4d} {ib.get(f,0):4d}  {f}')
