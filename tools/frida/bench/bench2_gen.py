import os,sys,json
B=sys.argv[1]
OWNED='every_country = { limit = { num_locations > 0 } every_owned_location = { %s } }'
LANDED='every_country = { limit = { num_locations > 0 } %s }'
EST='every_country = { limit = { any_estate = { estate_type != estate_type:crown_estate } } %s }'
DUE='DUE'  # factor = share of countries due per month, measured by due_share probe
# name: (body, repeat count, per-month factor, system)
H = {
 'visit_urbanization': (OWNED % 'fe_urbanization_step = yes', 1, 1/12, 'Urbanization (yearly visit)'),
 'visit_literacy': (OWNED % 'fe_literacy_step = yes', 1, 1/12, 'Literacy (yearly visit)'),
 'visit_epbm_pricing': (OWNED % 'fe_epbm_price_location_buildings = yes', 1, 1/12, 'Building upkeep pricing, AI locations (yearly visit)'),
 'visit_ceilings': (OWNED % 'fe_wealth_raise_map_mode_ceilings = yes', 2, 1/12, 'Wealth map ceilings (yearly visit)'),
 'visit_reconcile': (OWNED % 'fe_wealth_reconcile_location = yes', 1, 1/48, 'Wealth reconcile (every 4th visit)'),
 'visit_census': (OWNED % 'fe_wealth_reconcile_and_census_location = yes', 1, 1/48, 'Wealth reconcile + census (every 4th visit)'),
 'epbm_charge': (EST % 'if = { limit = { is_ai = yes } fe_epbm_aggregate_maintenance = yes } else = { fe_epbm_calculate_maintenance = yes } fe_epbm_change_estate_gold = yes', 5, DUE, 'Estate gold charge (epbm.1, rank cadence)'),
 'valve': (LANDED % 'fe_wealth_set_national_savings_valves = yes', 5, 1/12, 'Estate savings valves (AI yearly)'),
 'epbm_foreign': ('every_country = { limit = { is_ai = yes any_estate = { estate_type != estate_type:crown_estate } } fe_epbm_price_foreign = yes }', 5, 1/12, 'Foreign building pricing (epbm.2, yearly)'),
 'slider_country': (LANDED % 'fe_slider_demand_country_month = yes', 5, DUE, 'Slider spending update (rank cadence)'),
 'minting_country': (LANDED % 'fe_minting_country_pass = yes', 5, DUE, 'Minting pass (rank-style cooldown)'),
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
meta={}
for k,(body,count,factor,system) in H.items():
    txt = body if count==1 else 'while = {\n\tcount = %d\n\t%s\n}\n' % (count, body)
    open(os.path.join(B,k+'.txt'),'w').write(txt+'\n')
    meta[k]={'count':count,'factor':factor,'system':system}
json.dump(meta,open(os.path.join(B,'meta.json'),'w'),indent=1)
# due share probe: share of estate countries due per month under the 1/3/6/12 schedule
open(os.path.join(B,'due_share_probe.txt'),'w').write('''set_local_variable = { name = due value = 0 }
set_local_variable = { name = n value = 0 }
every_country = {
	limit = { num_locations > 0 }
	change_local_variable = { name = n add = 1 }
	change_local_variable = { name = due add = { value = 1 divide = fe_epbm_charge_interval } }
}
debug_log = "FEDUE countries [SCOPE.GetLocalVariable('n').GetValue|0] due_per_month [SCOPE.GetLocalVariable('due').GetValue|2]"
''')
print(len(H),'harnesses')