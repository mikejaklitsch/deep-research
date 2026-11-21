import frida, json, sys, time, os
rvas=sys.argv[1].split(','); flag=sys.argv[2]; out=sys.argv[3]
s=frida.attach("eu5.exe"); sc=s.create_script(open(os.path.join(os.path.dirname(__file__),sys.argv[4] if len(sys.argv)>4 else "counter.js"),encoding="utf-8").read()); sc.load()
print(sc.exports_sync.arm(rvas),flush=True)
res={}
# Phases are driven by marker files that the WSL side creates: start_<tag>, stop_<tag>; quit when 'done' exists.
while not os.path.exists(flag+"done"):
    for f in sorted(os.listdir(os.path.dirname(flag))):
        p=os.path.join(os.path.dirname(flag),f)
        if f.startswith(os.path.basename(flag)+"start_"):
            sc.exports_sync.reset(); os.remove(p); print("reset",f,flush=True)
        elif f.startswith(os.path.basename(flag)+"stop_"):
            res[f.split("stop_")[1]]=sc.exports_sync.read(); os.remove(p); print("read",f,flush=True)
    time.sleep(0.1)
os.remove(flag+"done")
json.dump(res,open(out,"w")); sc.exports_sync.disarm(); s.detach(); print("saved",flush=True)
