import frida, json, sys, time
secs=float(sys.argv[1]); out=sys.argv[2]
s=frida.attach("eu5.exe")
sc=s.create_script(open(__file__.replace("sample.py","sampler.js"),encoding="utf-8").read())
sc.load()
t0=time.time()
r=sc.exports_sync.sample(secs, 2, 90)
r["wall"]=time.time()-t0
json.dump(r,open(out,"w"))
print("rounds",r["rounds"],"threads",len(r["perThread"]),"wall %.1f"%r["wall"])
sc.unload(); s.detach()
