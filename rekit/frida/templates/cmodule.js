// CModule hook: onEnter runs as C inside the target (no JS per call). Placeholders: ADDRESS (JS expression, see
// module_addr / export_addr), C_BODY (C statements in onEnter; `ic` is the GumInvocationContext, `calls` the
// counter). rpc: count() returns the counter.
const counter = Memory.alloc(4);
const cm = new CModule(`
#include <gum/guminterceptor.h>
#include <glib.h>

extern volatile gint calls;

void onEnter (GumInvocationContext * ic)
{
  calls++;   /* plain increment: exact on one thread, may undercount across threads */
  {{C_BODY}}
}
`, { calls: counter });

Interceptor.attach({{ADDRESS}}, cm);

rpc.exports = {
  count() { return counter.readS32(); }
};
