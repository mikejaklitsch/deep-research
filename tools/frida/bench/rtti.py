# Find classes whose RTTI name matches a pattern and print their vtable slots 0..30 (function RVAs).
import os,sys,re,struct
os.environ['EU5_EXE_TAG']='146'; sys.path.insert(0,os.path.expanduser('~/pp_ai_run/re'))
import xref
data,BASE=xref.data,xref.BASE
pat=re.compile(sys.argv[1].encode()); nslots=int(sys.argv[2]) if len(sys.argv)>2 else 30
text=xref.secs['.text']
for m in re.finditer(rb'\.\?AV[\w@?$]+@@',data):
    name=m.group(0)
    if not pat.search(name): continue
    td_off=m.start()-16; td_rva=xref.off2rva(td_off)
    # COLs reference the type descriptor RVA at offset 12
    needle=struct.pack('<I',td_rva)
    i=0
    while True:
        i=data.find(needle,i)
        if i<0: break
        col_off=i-12
        if struct.unpack_from('<I',data,col_off)[0]==1:
            col_va=BASE+xref.off2rva(col_off)
            j=data.find(struct.pack('<Q',col_va))
            while j>=0:
                vt=j+8; slots=[]
                for k in range(nslots):
                    p=struct.unpack_from('<Q',data,vt+8*k)[0]-BASE
                    if not (text.VirtualAddress<=p<text.VirtualAddress+text.Misc_VirtualSize): break
                    slots.append(p)
                print(name.decode(),f'vtable {xref.off2rva(vt):#x}',' '.join(f'{k}:{s:#x}' for k,s in enumerate(slots)))
                j=data.find(struct.pack('<Q',col_va),j+8)
        i+=4
