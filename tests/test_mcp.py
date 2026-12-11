"""T13: mcp/server.py through a real MCP stdio client. Ghidra tools run only when RK_SKIP_GHIDRA is not set."""
from local_data import need_target
import asyncio, glob, json, os, sys, tarfile, tempfile
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
G = ROOT / "tests/golden/t5b"
SERVER = ROOT / "mcp" / "server.py"
GOLD_T5B = ROOT / "tests/golden/t5b_ntw"
TOOLS = {"targets", "pe_info", "func_of", "cstr", "find", "ptrs_to", "read", "dis_around", "dis_span", "dis_before",
         "decompile", "xrefs",
         "refs", "callers", "ptrs", "ops", "offset", "nav_known", "nav_card", "nav_show", "nav_search",
         "annotate_body", "symbol_get", "symbol_list", "match", "judge_run", "width",
         "rtti_classes", "rtti_vtable", "rtti_owners", "nav_tree", "nav_callers", "nav_refs", "replay", "rec_spec",
         "entfield", "luareg", "eu5_define", "eu5_modifier_global",
         "eu5_defines", "eu5_modifier", "eu5_define_value", "eu5_hidden_defines",
         "eu5_card", "ntw_anim", "ntw_kvmap", "ntw_kvrefs", "seen", "sentinel_hits", "haiku_stats", "fstrings",
         "ghidra_tree", "annotate_files", "nav_unread", "nav_label", "anyrefs", "scan_grep", "emu_call", "judge_split"}


async def _with_server(fn, env=None):
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], cwd=str(ROOT), env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


async def _call(s, tool_name, /, **args):
    res = await s.call_tool(tool_name, args)
    text = "".join(c.text for c in res.content if c.type == "text")
    assert not res.isError, f"{tool_name} {args}: protocol error: {text}"
    return text


def _run(fn, env=None):
    return asyncio.run(_with_server(fn, env))


def test_mcp_tools_listed():
    need_target("eu5-1.4.9")
    async def go(s):
        names = {t.name for t in (await s.list_tools()).tools}
        assert names == TOOLS, f"tool set differs: {sorted(names ^ TOOLS)}"
        assert "eu5-1.4.9" in await _call(s, "targets")
    _run(go)


def test_mcp_errors_are_text():
    async def go(s):
        out = await _call(s, "func_of", target="no-such-target", addr="0x1000")
        assert out.startswith("error:"), out
        out = await _call(s, "read", target="eu5-1.4.9", addr="0x1", n=4)
        assert out.startswith("error:"), out          # outside the image
    _run(go)


def test_mcp_pe_eu5():
    need_target("eu5-1.4.9")
    async def go(s):
        t = "eu5-1.4.9"
        assert "bits 64" in await _call(s, "pe_info", target=t)
        assert await _call(s, "find", target=t, text="GameStateTick.ForceSerial") == "0x14c8a1e94"
        assert (await _call(s, "func_of", target=t, addr="0x14c8a1e94")).startswith("0x14c8a1e94 0x")
        assert "GameStateTick.ForceSerial" in await _call(s, "cstr", target=t, addr="0x14c8a1e94")
        assert await _call(s, "read", target=t, addr="0x14c8a1e94", n=4) != ""
        hits = await _call(s, "ptrs_to", target=t, addr="0x14c8a1e94", limit=5)
        assert hits.startswith("0x14c8a1e94"), hits
        dis = await _call(s, "dis_around", target=t, addr="0x14c89d68a", before=8, count=4)
        assert "=> 0x14c89d68a" in dis, dis
        assert await _call(s, "find", target=t, text="no such string here") == "no matches"
    _run(go)


def test_mcp_disasm_ntw():
    need_target("ntw-1.3.0")
    async def go(s):
        t = "ntw-1.3.0"
        span = await _call(s, "dis_span", target=t, start="0x401710", end="0x401730")
        assert span.splitlines()[0].startswith("   0x401710"), span
        before = await _call(s, "dis_before", target=t, addr="0x401730", n=3)
        assert before.splitlines()[-1].startswith("=> 0x401730"), before
        around = await _call(s, "dis_around", target=t, addr="0x7ee750", before=6, count=10)
        assert "=> 0x7ee750" in around, around
        assert (await _call(s, "ptrs_to", target=t, addr="0x7ee750", limit=3)).startswith("0x7ee750")
    _run(go)


def test_mcp_new_tools_smoke():
    need_target("eu5-1.4.0", "eu5-1.4.9", "ntw-1.3.0")
    async def go(s):
        hits = await _call(s, "refs", target="eu5-1.4.9", addr="0x14c8a1e94")
        assert "site 0x14456aad3" in hits, hits[:300]      # disp field of the instruction at 0x14456aad0
        card = await _call(s, "nav_card", target="ntw-1.3.0", addr="0x7ee750")
        assert "FUN_007ee750" in card, card[:300]
        m = await _call(s, "match", addr="0x145671100", from_target="eu5-1.4.0", to_target="eu5-1.4.9", top=5)
        assert "0x147ec6750" in m, m[:300]
        w = await _call(s, "width", target="ntw-1.3.0", addr="6a23d0")
        assert w.endswith(" u8"), w
        bad = await _call(s, "nav_card", target="no-such-target", addr="0x1000")
        assert bad.startswith("error:"), bad
    _run(go)


def test_mcp_t13_2_smoke():
    need_target("eu5-1.4.9", "ntw-1.3.0")
    async def go(s):
        tree = await _call(s, "nav_tree", target="ntw-1.3.0", addr="0x7ee750")
        assert "7ee750" in tree, tree[:300]
        cls = await _call(s, "rtti_classes", target="eu5-1.4.9", grep="CJominiTrigger")
        assert cls != "no classes" and "CJominiTrigger" in cls, cls[:300]
        rep = await _call(s, "replay", target="ntw-1.3.0", addr="7ec560",
                          case_dirs=[os.path.expanduser("~/ntw-ai-bridge/runs/rec/chaos60_1106_151603")])
        assert "PASS" in rep, rep[:300]
        lua = await _call(s, "luareg", target="ntw-1.3.0")
        assert lua.strip() and lua != "no tables", lua[:300]
        held = await _call(s, "replay", target="ntw-1.3.0", addr="7ec560", case_dirs=[], split="held")
        assert held.startswith("error:"), held                 # held-out split is gated like the CLI
    _run(go)


def test_mcp_t13_3_smoke():
    need_target("eu5-1.4.9", "ntw-1.3.0")
    async def go(s):
        card = await _call(s, "eu5_card", target="eu5-1.4.9", addr="0x148220f00")
        assert "LAMBDA 148220f00" in card, card[:300]
        assert await _call(s, "ntw_anim", target="ntw-1.3.0", anim_id="0x1fa") == "506 0x1fa RIDER_ATTACK_BLOCKED_1"
        assert (await _call(s, "ntw_anim", target="ntw-1.3.0", anim_id="99999")).startswith("error:")
        kv = await _call(s, "ntw_kvmap", target="ntw-1.3.0", start="0xf41d00", end="0xf41f82")
        assert kv.strip() == (GOLD_T5B / "kvmap_fatigue.txt").read_text(encoding="utf-8").strip(), kv[:300]
        rows = await _call(s, "ntw_kvrefs", target="ntw-1.3.0", map_path=str(GOLD_T5B / "kvmap_rules.txt"))
        assert rows.splitlines()[0] == (GOLD_T5B / "kvrefs_rules.txt").read_text(encoding="utf-8").splitlines()[0], rows[:300]
        rec = os.path.expanduser("~/ntw-ai-bridge/runs/rec/chaos60_1106_151603")
        sn = await _call(s, "seen", target="ntw-1.3.0", addr="0x7ec560", rec=rec)
        assert sn.startswith("7ec560: ") and "cases" in sn, sn[:300]
        assert await _call(s, "sentinel_hits", target="ntw-1.3.0", rec_dir="/no/such/rec") == "no sentinel hits"
        d = tempfile.mkdtemp()
        with tarfile.open(ROOT / "tests/golden/fixtures/t10b5/kloop_logs.tar.gz") as tf:
            tf.extractall(d, filter="data")
        paths = glob.glob(str(Path(d) / "kloop_run*.log"))
        hs = await _call(s, "haiku_stats", target="ntw-1.3.0", paths=paths)
        want = (ROOT / "tests/golden/t10b5/haiku_all.stdout").read_text(encoding="utf-8").strip()
        assert hs == want, hs[:300]
        fs = await _call(s, "fstrings", target="eu5-1.4.9", addrs=["0x140ef21e0"])
        assert fs.startswith("0x140ef21e0 ["), fs[:300]
    _run(go)


def test_mcp_ghidra_ntw():
    need_target("ntw-1.3.0")
    if os.environ.get("RK_SKIP_GHIDRA"):
        print("skipped (RK_SKIP_GHIDRA)")
        return

    async def go(s):
        t = "ntw-1.3.0"
        dec = await _call(s, "decompile", target=t, addrs=["0x7ee750"])
        assert dec.startswith("== 0x7ee750"), dec[:200]
        assert "no function" not in dec, dec[:200]
        assert len(dec) > 100, dec[:200]
        xr = await _call(s, "xrefs", target=t, addrs=["0x7ee750"])
        assert "0x7ee750 <-" in xr or xr == "no references", xr
    _run(go)


def test_mcp_eu5_define_value_smoke():
    need_target("eu5-1.4.9")
    async def go(s):
        out = await _call(s, "eu5_define_value", target="eu5-1.4.9", ns="NAI", name="AI_LOCAL_POPULATION_CAPACITY_UTILITY")
        gold = json.loads((G / "define_value_149_NAI_AI_LOCAL_POPULATION_CAPACITY_UTILITY.json").read_text(encoding="utf-8"))
        got = {line.split("\t")[0] for line in out.splitlines() if line.startswith("0x")}
        assert got == set(gold["globals"]), out[:300]
        assert "vtable 0x" in out, out[:300]
        assert (await _call(s, "eu5_define_value", target="eu5-1.4.9", ns="NO", name="SUCH_DEFINE")) == "no define value"
    _run(go)


def test_mcp_n10_smoke():
    need_target("eu5-1.4.9", "ntw-1.3.0")
    """N10 tools on read-only targets. The writing tools get temp paths only; ghidra_tree needs Ghidra."""
    tmp = Path(tempfile.mkdtemp(prefix="rk-mcp-n10-"))

    async def go(s):
        refs = await _call(s, "anyrefs", target="eu5-1.4.9", addrs=["0x14c8a1e94"])
        assert "0x14456aad3" in refs, refs[:300]
        hits = await _call(s, "scan_grep", target="ntw-1.3.0", regex=r"^mov eax, 0x146d888$", opcodes=["b8"])
        assert "0x44568c" in hits, hits[:300]
        ret = await _call(s, "emu_call", target="ntw-1.3.0", addr="0x447480")
        assert ret.endswith("0x1475d58"), ret
        assert (await _call(s, "emu_call", target="ntw-1.3.0", addr="0x447480", conv="nope")).startswith("error:")
        un = await _call(s, "nav_unread", target="ntw-1.3.0", addr="0x7ee750", depth=1)
        assert un and not un.startswith("error:"), un[:300]
        src = tmp / "f_14c8a1e94.c"
        src.write_text("void f_14c8a1e94(void)\n{\n    return;\n}\n", encoding="utf-8")
        ann = await _call(s, "annotate_files", target="eu5-1.4.9", paths=[str(src)])
        assert ann == str(tmp / "f_14c8a1e94.ann.c") and (tmp / "f_14c8a1e94.ann.c").exists(), ann
        cap = tmp / "captures.jsonl"
        cap.write_text(json.dumps({"fn": "c8a1e94", "kind": "k", "p": 1}) + "\n", encoding="utf-8")
        cases = tmp / "cases"
        sp = await _call(s, "judge_split", target="eu5-1.4.9", captures=[str(cap)], cases=str(cases))
        assert sp == "14c8a1e94 1", sp
        assert (cases / "index.json").exists() and (cases / "14c8a1e94.jsonl").exists()
        if not os.environ.get("RK_SKIP_GHIDRA"):
            out = tmp / "ghidra_out"
            paths = await _call(s, "ghidra_tree", target="ntw-1.3.0", addrs=["0x7ee750"], depth=1, max_funcs=2,
                                out=str(out))
            assert not paths.startswith("error:") and (out / "calls.tsv").exists(), paths[:300]
        else:
            print("ghidra_tree skipped (RK_SKIP_GHIDRA)")
    _run(go)


def test_mcp_n10_nav_label_temp_targets():
    """nav_label writes the labels file of a target. A copy of the eu5-1.4.9 target points at a temp labels file, and
    the server reads targets from RK_TARGETS_DIR, so the real labels.tsv is never touched."""
    tmp = Path(tempfile.mkdtemp(prefix="rk-mcp-n10-label-"))
    labels = tmp / "labels.tsv"
    labels.write_text("", encoding="utf-8")
    toml = (ROOT / "targets/eu5-1.4.9.toml").read_text(encoding="utf-8")
    assert 'labels = "targets/eu5-1.4.9/labels.tsv"' in toml
    (tmp / "targets").mkdir()
    (tmp / "targets/eu5-1.4.9.toml").write_text(
        toml.replace('labels = "targets/eu5-1.4.9/labels.tsv"', f'labels = "{labels}"'), encoding="utf-8")
    env = {**os.environ, "RK_TARGETS_DIR": str(tmp / "targets")}

    async def go(s):
        line = await _call(s, "nav_label", target="eu5-1.4.9", addr="0x147ec6750", text="N10 smoke label")
        assert line == "147ec6750\tN10 smoke label", line
        assert "N10 smoke label" in labels.read_text(encoding="utf-8")
    _run(go, env)


def test_mcp_refs_marks_unverified_hits():
    """refs and anyrefs mark code references that are not instruction operands, as rk scan refs does; strict hides
    them. eu5-1.4.9 0x14809f3c0: two unverified hits (0x147f36337 inside vmovss, 0x14809f338 inside lea)."""
    from rekit import target as T
    if not T.load("eu5-1.4.9").exe.exists():
        print("skipped: the eu5-1.4.9 exe is missing")
        return
    addr = "0x14809f3c0"

    async def go(s):
        return {"refs": await _call(s, "refs", target="eu5-1.4.9", addr=addr),
                "refs_strict": await _call(s, "refs", target="eu5-1.4.9", addr=addr, strict=True),
                "any": await _call(s, "anyrefs", target="eu5-1.4.9", addrs=[addr]),
                "any_strict": await _call(s, "anyrefs", target="eu5-1.4.9", addrs=[addr], strict=True)}
    out = _run(go)
    rows = out["refs"].splitlines()
    marked = [r for r in rows if "[unverified:" in r]
    unmarked = [r for r in rows if "[unverified:" not in r]
    assert len(marked) == 2, marked
    assert [r.split()[2] for r in marked] == ["0x147f36337", "0x14809f338"], marked
    assert out["refs_strict"].splitlines() == unmarked, out["refs_strict"][:300]
    any_rows = out["any"].splitlines()
    any_marked = [r for r in any_rows if "[unverified:" in r]
    assert len(any_marked) == 2, any_marked
    assert out["any_strict"].splitlines() == [r for r in any_rows if "[unverified:" not in r]
    print(f"refs: {len(rows)} hits, {len(marked)} marked; strict {len(unmarked)} lines")
