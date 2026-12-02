#!/usr/bin/env python3
"""Recreate all measured tables in Section 7 and Appendix I from archived raw data."""
from pathlib import Path
import json, csv, statistics as st
P=Path(__file__).resolve().parent
OUT=P.parent/'tables'; OUT.mkdir(exist_ok=True)
OLD=P/'inherited'/'validation'; NEW=P/'new'
names={'aspen-stream':'ASPEN explicit','aspen':'ASPEN explicit','haystack-designated':'Haystack (designated)','haystack':'Haystack','coded':r'\schbs{}','r2':r'\rTwo{}','prawns':'PRAWNS-Hash','prawns-indexed':'PRAWNS indexed'}
order=['aspen-stream','haystack-designated','coded','r2']
small=['aspen','haystack','prawns','prawns-indexed','coded','r2']
def read(p):return json.loads(p.read_text())
def num(x,d=2):return f'{x:,.{d}f}'.replace(',',r'\,')
def med(ts,k):return st.median(t[k] for t in ts)
def modes(j,m):return [t for t in j['trials'] if t['mode']==m]
def rng(ts,k):
 a=[t[k] for t in ts];return f'{num(st.median(a),1)} [{num(min(a),1)}, {num(max(a),1)}]'
def tab(fn,rows): (OUT/f'{fn}.tex').write_text('\n'.join(' & '.join(map(str,row))+r' \\' for row in rows)+'\n'+r'\bottomrule'+'\n')
J={s:read(OLD/'role_initialization'/'reference'/s/'metrics.json') for s in order}
rows=[]; roles=[]; cold=[]; io=[]
for s,j in J.items():
 a=j['setup']; fresh=modes(j,'fresh'); warm=modes(j,'resident'); compact=modes(j,'resident-compact');
 rows.append([names[s],num(a['setup_ms']/1000),a['setup_workers'],num(a['public_bytes']/2**20),num(a['private_bytes_initial']/1024,1),num(med(fresh,'online_wall_ms')),num(med(warm,'online_wall_ms'))])
 roles.append([names[s],num(med(warm,'phase1_ms')),num(med(warm,'prepare_ms')),num(med(warm,'phase2_ms')),num(med(warm,'combine_ms')),num(med(warm,'request_bytes')/1024,1),num(med(warm,'response_bytes')/1024,1)])
 cold.append([names[s],rng(fresh,'online_wall_ms'),rng(warm,'online_wall_ms'),rng(compact,'online_wall_ms')])
 io.append([names[s],num(a['public_allocated_bytes']/2**20),num(a['private_allocated_initial']/1024,1),num(a['dealer_rss_kib']/1024,1),num(j['initialization']['all_service_start_ms']),num(st.median(j['initialization']['trustee_rss_kib'])/1024)])
tab('reference',rows);tab('roles',roles);tab('range',cold);tab('physical',io)
rows=[]
for s in small:
 j=read(OLD/'role_initialization'/'h5'/s/'metrics.json');a=j['setup'];rows.append([names[s],num(a['setup_ms']/1000,3),num(a['public_bytes']/2**20),num(a['private_bytes_initial']/1024,1),rng(modes(j,'fresh'),'online_wall_ms'),rng(modes(j,'resident'),'online_wall_ms')])
tab('small',rows)
rows=[]
for s,h in [(s,5) for s in small]+[('haystack',10)]:
 j=read(NEW/f'fixed8-new-h{h}'/s/'metrics.json');a=j['setup'];ts=j['trials'];assert j['requested_trials']==32
 rows.append([names[s],h,f'{len(ts)}/32',num(a['setup_ms']/1000,3),num(a['public_bytes']/2**20),num(a['private_bytes_initial']/1024,1),num(med(ts,'online_wall_ms'))])
tab('capacity',rows)
rows=[];rangerows=[]
for s in order:
 j=read(NEW/'network-h5'/s/'metrics.json');assert len(j['trials'])==12 and all(t['independent_native_verified'] for t in j['trials']); ts=[[t for t in j['trials'] if t['rtt_ms']==r] for r in [None,20,80,200]]
 rows.append([names[s]]+[num(med(t,'online_wall_ms')) for t in ts]);rangerows.append([names[s]]+[rng(t,'online_wall_ms') for t in ts])
tab('network',rows);tab('network-range',rangerows)
# Older committee sweep and H10 emulation, different software and process regime
rows=[]
with (OLD/'matching'/'local.csv').open() as f:
 data=list(csv.DictReader(f))
for n in [4,8,12,16,24,40]:
 r=[n]
 for s in ['aspen','haystack','prawns','prawns-indexed','coded','r2']:
  found=[x for x in data if x['experiment']==f'n{n}' and (x['scheme']==s or (s=='haystack' and x['scheme']=='haystack-designated'))]
  r.append(num(float(found[0]['online_median_ms'])) if found else '--')
 rows.append(r)
tab('sweep',rows)
rows=[]
with (OLD/'matching'/'network.csv').open() as f:data=list(csv.DictReader(f))
for s in order:
 rows.append([names[s]]+[num(float(next(x['online_median_ms'] for x in data if x['experiment']=='ref-all' and x['scheme']==s and int(x['rtt_ms'])==r))) for r in [0,20,80,200]])
tab('old-network',rows)
# Table data for exact-output arithmetic ablation
rows=[]
with (OLD/'dealer_arithmetic'/'final-h10'/'measurements.csv').open() as f:data=list(csv.DictReader(f))
for mode in ['reference','gfni','gfni-factor']:
 x=next(x for x in data if x['mode']==mode);assert x['status']=='verified';rows.append([mode,num(float(x['time_elapsed_seconds'])),num(float(x['peak_rss_kib'])/1024)])
tab('arithmetic',rows)
print('Generated',len(list(OUT.glob('*.tex'))),'tables from archived evidence')
