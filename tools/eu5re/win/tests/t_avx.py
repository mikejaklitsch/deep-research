import sys, os; sys.path.insert(0, os.path.dirname(__file__))
from live_emu import Live
lv = Live(); x = lv.ctx()
orig = x._avx
def dbg(u):
    try:
        r = orig(u); print("avx hook", r); return r
    except Exception as e:
        import traceback; traceback.print_exc(); return False
x.u.hook_add(__import__("unicorn").UC_HOOK_INSN_INVALID, dbg)
try:
    x.call(0x14821fb70, x.alloc(0x100), x.alloc(0x400), x.alloc(8), x.alloc(0x400), stack=[0, 0], limit=200)
except Exception as e: print(e)
