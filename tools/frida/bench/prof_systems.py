import csv,sys,collections
SCH='common/scripted_effects/fe_wealth_scheduler.txt'; PUL='common/on_action/fe_pulses.txt'
M={ # system: list of (location, kind prefix, pick)
 'visit_urbanization':[(SCH+':76','effect','max')],
 'visit_literacy':[(SCH+':77','effect','max')],
 'visit_epbm_pricing':[(SCH+':78','effect','max')],
 'visit_census':[(SCH+':79','effect','fewest')],
 'visit_reconcile':[(SCH+':80','effect','max')],
 'visit_ceilings':[(SCH+':81','effect','max')],
 'projection':[(PUL+':36','effect','max')],
 'capital_fort':[(PUL+':37','effect','max')],
 'war_momentum':[('events/fe_war_momentum_events.txt:4','event (immediate)','max')],
 'frontage_monthly':[('events/fe_combat_events.txt:6','event (immediate)','max')],
 'market_pulse':[(PUL+':126','on_actions (effect)','max')],
 'global_misc':[(PUL+f':{n}','effect','max') for n in (7,9,12,13,19,21,22)],
 'slider_fill':[(PUL+':14','effect','max')],
 'market_attraction':[(PUL+':18','effect','max')],
 'provisions_month':[(PUL+':16','effect','max')],
 'daily_scan':[(PUL+':146','on_actions (effect)','max')],
 'heir_spare':[('common/on_action/fe_character_events.txt:156','on_actions (effect)','max')],
 'epbm_charge':[('events/fe_epbm_events.txt:12','event (immediate)','max')],
 'valve':[('events/fe_wealth_events.txt:50','event (immediate)','max')],
 'epbm_foreign':[('events/fe_epbm_events.txt:38','event (immediate)','max')],
 'slider_country':[('events/fe_slider_demand_events.txt:21','event (immediate)','max')],
 'minting_country':[('events/fe_minting_events.txt:7','event (immediate)','max')],
}
def load(path,months=12):
    rows=list(csv.reader(open(path),delimiter=';'))[1:]
    idx=collections.defaultdict(list)
    for r in rows:
        kind,_,loc=r[0].partition(' @ ')
        idx[loc].append((kind,float(r[6]),float(r[1]),int(r[2])))
    out={}
    for sysname,parts in M.items():
        tot=0
        for loc,kind,pick in parts:
            c=[x for x in idx.get(loc,[]) if x[0]==kind]
            if not c: continue
            x=min(c,key=lambda x:x[3]) if pick=='fewest' else max(c,key=lambda x:x[1])
            tot+=x[2]  # bottleneck seconds
        out[sysname]=tot/months*1000
    return out
if __name__=='__main__':
    for k,v in sorted(load(sys.argv[1]).items(),key=lambda x:-x[1]): print(f"{v:7.1f} ms/mo  {k}")
