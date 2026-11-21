"""Offline Frida bench tools (T11c): ports of the old tools/frida_bench/ scripts that only read or write files.

    rk bench gen DIR                          benchmark harness scripts + meta.json (bench2_gen)
    rk bench report DIR PROF_CSV --raw FILE   run time vs describe vs profiler, ms per game month (bench4_report)
    rk bench prof PROF_CSV                    profiler ms per month per system (prof_systems)
    rk [-t TARGET] bench fstrings ADDR...     strings referenced by the function containing each address (fstrings)

The live tools (anything that attaches to eu5.exe, and the .js probes) stay in the old tree. Addresses are VAs.
"""
import json
import math
import os
import re
import statistics
import numpy as np

DUE = 173.24 / 1609            # share of countries due per month under the 1/3/6/12 schedule (measured 1.4.6)
TRIVIAL_RUN = "0x97c5c60"      # console command entry (1.4.6)
TRIVIAL_DESC = "0xef21e0"      # description pass (1.4.6)

# ---- gen (bench2_gen.py) ------------------------------------------------------------------------------------------
OWNED = 'every_country = { limit = { num_locations > 0 } every_owned_location = { %s } }'
LANDED = 'every_country = { limit = { num_locations > 0 } %s }'
EST = 'every_country = { limit = { any_estate = { estate_type != estate_type:crown_estate } } %s }'
HARNESSES = {
    'visit_urbanization': (OWNED % 'fe_urbanization_step = yes', 1, 1/12, 'Urbanization (yearly visit)'),
    'visit_literacy': (OWNED % 'fe_literacy_step = yes', 1, 1/12, 'Literacy (yearly visit)'),
    'visit_epbm_pricing': (OWNED % 'fe_epbm_price_location_buildings = yes', 1, 1/12, 'Building upkeep pricing, AI locations (yearly visit)'),
    'visit_ceilings': (OWNED % 'fe_wealth_raise_map_mode_ceilings = yes', 2, 1/12, 'Wealth map ceilings (yearly visit)'),
    'visit_reconcile': (OWNED % 'fe_wealth_reconcile_location = yes', 1, 1/48, 'Wealth reconcile (every 4th visit)'),
    'visit_census': (OWNED % 'fe_wealth_reconcile_and_census_location = yes', 1, 1/48, 'Wealth reconcile + census (every 4th visit)'),
    'epbm_charge': (EST % 'if = { limit = { is_ai = yes } fe_epbm_aggregate_maintenance = yes } else = { fe_epbm_calculate_maintenance = yes } fe_epbm_change_estate_gold = yes', 5, 'DUE', 'Estate gold charge (epbm.1, rank cadence)'),
    'valve': (LANDED % 'fe_wealth_set_national_savings_valves = yes', 5, 1/12, 'Estate savings valves (AI yearly)'),
    'epbm_foreign': ('every_country = { limit = { is_ai = yes any_estate = { estate_type != estate_type:crown_estate } } fe_epbm_price_foreign = yes }', 5, 1/12, 'Foreign building pricing (epbm.2, yearly)'),
    'slider_country': (LANDED % 'fe_slider_demand_country_month = yes', 5, 'DUE', 'Slider spending update (rank cadence)'),
    'minting_country': (LANDED % 'fe_minting_country_pass = yes', 5, 'DUE', 'Minting pass (rank-style cooldown)'),
    'projection': (LANDED % 'fe_projection_monthly_update = yes', 20, 1, 'Power projection (monthly, landed countries)'),
    'capital_fort': (LANDED % 'fe_war_momentum_ensure_capital_fortified = yes', 20, 1, 'Capital stockade check (monthly)'),
    'war_momentum': ('every_country = { limit = { OR = { at_war = yes has_variable = fe_momentum_army_size } } fe_war_momentum_update = yes }', 20, 1, 'War momentum (monthly, at war)'),
    'frontage_monthly': ('every_country = { fe_combat_frontage_monthly_update = yes }', 20, 1, 'Frontage monthly update (fe_war_ui.1)'),
    'market_pulse': ('every_market_in_world = { fe_epbm_clear_market_price_caches = yes fe_provisions_food_demand_market = yes fe_stockpile_scale_market = yes fe_slider_demand_apply_market = yes }', 20, 1, 'Market pulse (monthly, every market)'),
    'global_misc': ('fe_urbanization_step_unowned_locations = yes fe_stockpile_strip_orphan_locations = yes fe_slider_demand_strip_orphan_locations = yes fe_occupation_recheck_all_capitals = yes fe_frag_disband_resolved_collapses = yes fe_combat_prune_combat_maps = yes fe_minting_offset_month = yes', 20, 1, 'Global pulse small steps'),
    'slider_fill': ('fe_slider_demand_fill_markets = yes', 20, 1, 'Slider fill markets (monthly)'),
    'market_attraction': ('fe_market_attraction_update = yes', 20, 1, 'Market attraction (monthly call)'),
    'provisions_month': ('fe_provisions_month = yes', 20, 1, 'Provisions location reports, check only'),
    'daily_scan': ('fe_occupation_check_returned = yes fe_occupation_scan_watched_capitals = yes fe_combat_daily_countries_at_war = yes', 150, 30, 'Daily occupation + battle crowding scan'),
    'heir_spare': ('fe_heir_spare_register_dynasties = yes fe_heir_spare_sweep_heads = yes', 5, 1/12, 'Heir and spare (yearly global)'),
    'empty': ('set_local_variable = { name = x value = 0 }', 1, 0, 'empty'),
}
DUE_PROBE = '''set_local_variable = { name = due value = 0 }
set_local_variable = { name = n value = 0 }
every_country = {
\tlimit = { num_locations > 0 }
\tchange_local_variable = { name = n add = 1 }
\tchange_local_variable = { name = due add = { value = 1 divide = fe_epbm_charge_interval } }
}
debug_log = "FEDUE countries [SCOPE.GetLocalVariable('n').GetValue|0] due_per_month [SCOPE.GetLocalVariable('due').GetValue|2]"
'''


def gen(out_dir):
    """Write one harness per system, the due-share probe and meta.json into out_dir. Returns the harness count."""
    meta = {}
    for k, (body, count, factor, system) in HARNESSES.items():
        txt = body if count == 1 else 'while = {\n\tcount = %d\n\t%s\n}\n' % (count, body)
        with open(os.path.join(out_dir, k + '.txt'), 'w') as f:
            f.write(txt + '\n')
        meta[k] = {'count': count, 'factor': factor, 'system': system}
    with open(os.path.join(out_dir, 'meta.json'), 'w') as f:
        json.dump(meta, f, indent=1)
    with open(os.path.join(out_dir, 'due_share_probe.txt'), 'w') as f:
        f.write(DUE_PROBE)
    return len(HARNESSES)


# ---- report (bench4_report.py) and prof (prof_systems.py) ---------------------------------------------------------
PROF_LOC = {  # system: list of (location, kind prefix, pick)
    'visit_urbanization': [('common/scripted_effects/fe_wealth_scheduler.txt:76', 'effect', 'max')],
    'visit_literacy': [('common/scripted_effects/fe_wealth_scheduler.txt:77', 'effect', 'max')],
    'visit_epbm_pricing': [('common/scripted_effects/fe_wealth_scheduler.txt:78', 'effect', 'max')],
    'visit_census': [('common/scripted_effects/fe_wealth_scheduler.txt:79', 'effect', 'fewest')],
    'visit_reconcile': [('common/scripted_effects/fe_wealth_scheduler.txt:80', 'effect', 'max')],
    'visit_ceilings': [('common/scripted_effects/fe_wealth_scheduler.txt:81', 'effect', 'max')],
    'projection': [('common/on_action/fe_pulses.txt:36', 'effect', 'max')],
    'capital_fort': [('common/on_action/fe_pulses.txt:37', 'effect', 'max')],
    'war_momentum': [('events/fe_war_momentum_events.txt:4', 'event (immediate)', 'max')],
    'frontage_monthly': [('events/fe_combat_events.txt:6', 'event (immediate)', 'max')],
    'market_pulse': [('common/on_action/fe_pulses.txt:126', 'on_actions (effect)', 'max')],
    'global_misc': [(f'common/on_action/fe_pulses.txt:{n}', 'effect', 'max') for n in (7, 9, 12, 13, 19, 21, 22)],
    'slider_fill': [('common/on_action/fe_pulses.txt:14', 'effect', 'max')],
    'market_attraction': [('common/on_action/fe_pulses.txt:18', 'effect', 'max')],
    'provisions_month': [('common/on_action/fe_pulses.txt:16', 'effect', 'max')],
    'daily_scan': [('common/on_action/fe_pulses.txt:146', 'on_actions (effect)', 'max')],
    'heir_spare': [('common/on_action/fe_character_events.txt:156', 'on_actions (effect)', 'max')],
    'epbm_charge': [('events/fe_epbm_events.txt:12', 'event (immediate)', 'max')],
    'valve': [('events/fe_wealth_events.txt:50', 'event (immediate)', 'max')],
    'epbm_foreign': [('events/fe_epbm_events.txt:38', 'event (immediate)', 'max')],
    'slider_country': [('events/fe_slider_demand_events.txt:21', 'event (immediate)', 'max')],
    'minting_country': [('events/fe_minting_events.txt:7', 'event (immediate)', 'max')],
}


def prof_load(path, months=12):
    """System -> profiler ms per game month, from a profiling_roots.csv (';' separated)."""
    import collections
    import csv
    with open(path, newline='') as f:
        rows = list(csv.reader(f, delimiter=';'))[1:]
    idx = collections.defaultdict(list)
    for r in rows:
        kind, _, loc = r[0].partition(' @ ')
        idx[loc].append((kind, float(r[6]), float(r[1]), int(r[2])))
    out = {}
    for sysname, parts in PROF_LOC.items():
        tot = 0
        for loc, kind, pick in parts:
            c = [x for x in idx.get(loc, []) if x[0] == kind]
            if not c:
                continue
            x = min(c, key=lambda x: x[3]) if pick == 'fewest' else max(c, key=lambda x: x[1])
            tot += x[2]  # bottleneck seconds
        out[sysname] = tot / months * 1000
    return out


def prof_lines(path):
    return [f"{v:7.1f} ms/mo  {k}" for k, v in sorted(prof_load(path).items(), key=lambda x: -x[1])]


def report_lines(meta_dir, prof_csv, raw_path):
    prof = prof_load(prof_csv)
    with open(os.path.join(meta_dir, 'meta.json')) as f:
        meta = json.load(f)
    with open(os.path.join(meta_dir, 'bench4_counts.json')) as f:
        counts = json.load(f)
    with open(raw_path) as f:
        r = json.load(f)

    def parts(tag):
        c = r[tag]
        tot = max(c[TRIVIAL_RUN]['calls'] or [0])
        desc = sum(c[TRIVIAL_DESC]['calls'] or [0])
        return tot, desc

    base = statistics.median(parts(t)[0] for t in counts if t.startswith('empty'))
    lines = [f"trivial command overhead {base:.0f} ms (empties: "
             f"{', '.join(f'{parts(t)[0]:.0f}' for t in counts if t.startswith('empty'))})", ""]
    rows = []
    for tag, (name, n) in counts.items():
        if name == 'empty':
            continue
        tot, desc = parts(tag)
        f = meta[name]['factor']
        f = DUE if f == 'DUE' else f
        run = (tot - desc - base) / n * f
        d = desc / n * f
        rows.append((run, d, prof.get(name, 0), meta[name]['system'], n))
    rows.sort(key=lambda x: -x[0])
    lines.append(f"{'run ms/mo':>9} {'describe':>9} {'profiler':>9} {'prof/run':>8}  system (repeat count)")
    for run, d, p, s, n in rows:
        ratio = f"{p / run:6.1f}x" if run > 0.05 else "   n/a"
        lines.append(f"{run:9.1f} {d:9.1f} {p:9.1f} {ratio:>8}  {s} ({n})")
    lines.append(f"{sum(x[0] for x in rows):9.1f} {sum(x[1] for x in rows):9.1f} {sum(x[2] for x in rows):9.1f}"
                 f"           total")
    return lines


# ---- fstrings (fstrings.py) ---------------------------------------------------------------------------------------
_PRINTABLE = re.compile(r"[\x20-\x7e]+")


def _rip_index(pe):
    """Every RIP-relative disp32 in .text: (opcode RVA, target RVA), sorted by opcode RVA. A numpy byte scan, as
    the old xref index did it (no full decode): a ModRM byte with mod=00 rm=101 at pos, opcode at pos-1, end pos+5."""
    t = pe.section(".text")
    buf = np.frombuffer(pe.bytes_of(t), dtype=np.uint8)
    pos = np.nonzero((buf & 0xC7) == 0x05)[0]
    pos = pos[(pos >= 1) & (pos + 4 < len(buf))]
    disp = (buf[pos + 1].astype(np.int64) | (buf[pos + 2].astype(np.int64) << 8)
            | (buf[pos + 3].astype(np.int64) << 16) | (buf[pos + 4].astype(np.int64) << 24))
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    target = (t.rva + pos + 5) + disp
    ok = (target > 0) & (target < pe.size_of_image)
    return (t.rva + pos - 1)[ok], target[ok]


def _cstr(pe, rva):
    """The NUL-terminated printable string of at least 3 bytes that starts at rva (within 120 bytes), or None."""
    va = pe.base + rva
    try:
        raw = pe.read(va, 120)
    except Exception:
        return None
    e = raw.find(b"\0")
    if e < 3:
        return None
    s = pe.cstr(va, e)
    return s if _PRINTABLE.fullmatch(s) else None


def fstrings(pe, addrs):
    """For each VA: the function (pdata row) containing it, and its distinct printable strings referenced by the
    RIP-relative operands inside it. -> lines like the old tool's output, with VAs."""
    ins, tgt = _rip_index(pe)
    fb = pe.pdata[:, 0].astype(np.int64)
    fe = pe.pdata[:, 1].astype(np.int64)
    lines = []
    for va in addrs:
        a = va - pe.base
        i = np.searchsorted(fb, a, side="right") - 1
        b, e = int(fb[i]), int(fe[i])
        lo, hi = np.searchsorted(ins, b), np.searchsorted(ins, e)
        ss = []
        for t in tgt[lo:hi]:
            s = _cstr(pe, int(t))
            if s and s not in ss:
                ss.append(s)
        lines.append(f"{va:#x} [{pe.base + b:#x}-{pe.base + e:#x}, {e - b} bytes]: {ss[:25]}")
    return lines


# ---- CLI ----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    from .cli import hexaddr
    from . import target as T

    p = sub.add_parser("bench", help="offline Frida bench tools (files only)").add_subparsers(dest="cmd", required=True)

    def cmd_gen(a):
        print(gen(a.dir), "harnesses")
    g = p.add_parser("gen", help="write benchmark harness scripts and meta.json")
    g.add_argument("dir")
    g.set_defaults(func=cmd_gen)

    def cmd_report(a):
        for line in report_lines(a.dir, a.prof_csv, a.raw):
            print(line)
    r = p.add_parser("report", help="run time vs describe vs profiler, ms per game month")
    r.add_argument("dir", help="folder with meta.json and bench4_counts.json")
    r.add_argument("prof_csv", help="profiling_roots.csv")
    r.add_argument("--raw", required=True, help="bench4.json written by the Windows count.py run")
    r.set_defaults(func=cmd_report)

    def cmd_prof(a):
        for line in prof_lines(a.csv):
            print(line)
    pr = p.add_parser("prof", help="profiler ms per month per system")
    pr.add_argument("csv", help="profiling_roots.csv")
    pr.set_defaults(func=cmd_prof)

    def cmd_fstrings(a):
        from .pe import for_target
        pe = for_target(T.load(a.target))
        for line in fstrings(pe, [hexaddr(x) for x in a.addrs]):
            print(line)
    f = p.add_parser("fstrings", help="strings referenced by the function containing each address")
    f.add_argument("addrs", nargs="+")
    f.set_defaults(func=cmd_fstrings)
