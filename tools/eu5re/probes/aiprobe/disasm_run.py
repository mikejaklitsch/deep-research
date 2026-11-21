import frida, os, time
here = os.path.dirname(os.path.abspath(__file__))
s = frida.attach("eu5.exe"); sc = s.create_script(open(os.path.join(here, "dis.js")).read())
sc.on("message", lambda m, d: print(m.get("payload", m), flush=True)); sc.load(); time.sleep(2); s.detach()
