# 148236e40: p0 = 0 when the evaluation context (*param_5) has byte +0x4f7c == 2, else 1.0. EXAMPLE kernel.
from lib import FX


def run(x, a):
    ctx = x.q(a.stack[0])                      # *param_5
    p0 = 0 if (ctx != 0 and x.b(ctx + 0x4f7c) == 2) else FX
    return [p0, 0, 0, 0, 0]
