# For each function RVA: find 8-byte pointers to it in the image, treat the hit as a vtable slot,
# walk back to the vtable start (the slot after the COL pointer) and print the RTTI class name.
import os,sys,struct
os.environ['EU5_EXE_TAG']='146'; sys.path.insert(0,os.path.expanduser('~/pp_ai_run/re'))
import xref
data,BASE=xref.data,xref.BASE
def rva2off(r): return xref.rva2off(r)
def off2rva(o): return xref.off2rva(o)
def cname(col_va):
    col=rva2off(col_va-BASE)
    if col is None: return None
    sig,off,cdoff,td_rva=struct.unpack_from('<IIII',data,col)
    if sig!=1: return None
    o=rva2off(td_rva)
    if o is None: return None
    nm=data[o+16:o+16+200].split(b'\0')[0]
    return nm.decode(errors='replace')
def vslots(hit_off):
    # walk back while previous qword is a pointer into .text; the qword before the first slot is the COL
    o=hit_off
    while True:
        p=struct.unpack_from('<Q',data,o-8)[0]
        r=p-BASE
        t=xref.secs['.text']
        if t.VirtualAddress<=r<t.VirtualAddress+t.Misc_VirtualSize: o-=8; continue
        return o,p
for a in sys.argv[1:]:
    va=BASE+int(a,16); needle=struct.pack('<Q',va)
    start=0; hits=[]
    while True:
        i=data.find(needle,start)
        if i<0: break
        hits.append(i); start=i+8
    print(f"{a}: {len(hits)} pointer(s)")
    for h in hits[:6]:
        first,colp=vslots(h)
        print(f"   slot {(h-first)//8} of vtable at {off2rva(first):#x}  class {cname(colp)}")
