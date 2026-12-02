#!/usr/bin/env python3
"""Read raw metrics; summarize measured wall times, not extrapolated performance."""
from pathlib import Path
from statistics import median
import csv,json,sys
root=Path(sys.argv[1]);out=Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
rows=[];nets=[];capacity=[];roles=[]
for p in sorted(root.rglob('metrics.json')):
 d=json.loads(p.read_text());s=d['setup'];trial=d['trials'];name=p.parent.parent.name;scheme=d['scheme'];n=d['n'];h=d['height'];local=[x for x in trial if x['rtt_ms'] is None]
 if local:
  vals=[x['online_wall_ms'] for x in local];row={'experiment':name,'scheme':scheme,'N':n,'t':d['t'],'height':h,'local_samples':len(local),'setup_ms':s['setup_ms'],'setup_workers':s['setup_workers'],'dealer_rss_kib':s['dealer_rss_kib'],'online_median_ms':median(vals),'online_min_ms':min(vals),'online_max_ms':max(vals),'public_bytes':s['public_bytes'],'private_bytes_initial':s['private_bytes_initial'],'private_bytes_final':s.get('private_bytes_final'),'public_allocated_bytes':s['public_allocated_bytes'],'private_allocated_initial':s['private_allocated_initial'],'request_bytes_median':median(x['request_bytes'] for x in local),'response_bytes_median':median(x['response_bytes'] for x in local),'total_payload_bytes_median':median(x['request_bytes']+x['response_bytes'] for x in local),'signature_bytes':local[0]['signature_bytes']};rows.append(row)
  role={'experiment':name,'scheme':scheme,'N':n,'height':h,'samples':len(local)}
  for key in ('phase1_ms','prepare_ms','phase2_ms','combine_ms','verify_ms'):role[key+'_median']=median(x[key] for x in local)
  for key in ('phase1_per_process_ms','phase2_per_process_ms'): role[key+'_median']=median([v for x in local for v in x.get(key,[])]) if any(key in x for x in local) else None
  roles.append(role)
 for rtt,rate in sorted({(x['rtt_ms'],x['mbps_per_link']) for x in trial if x['rtt_ms'] is not None}):
  a=[x for x in trial if (x['rtt_ms'],x['mbps_per_link'])==(rtt,rate)];v=[x['online_wall_ms'] for x in a];nets.append({'experiment':name,'scheme':scheme,'N':n,'height':h,'rtt_ms':rtt,'mbps_per_link':rate,'samples':len(a),'online_median_ms':median(v),'online_min_ms':min(v),'online_max_ms':max(v),'relay_median_ms':median(x['relay_ms'] for x in a)})
 if name.startswith('fixed'):capacity.append({'experiment':name,'scheme':scheme,'N':n,'height':h,'requested':d.get('requested_trials',32),'completed':len(trial),'public_bytes':s['public_bytes'],'private_bytes_initial':s['private_bytes_initial'],'last_leaf':trial[-1]['q']})
for filename,rr in [('local.csv',rows),('network.csv',nets),('capacity.csv',capacity),('roles.csv',roles)]:
 if rr:
  with (out/filename).open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rr[0]));w.writeheader();w.writerows(rr)
print(f'{len(rows)} local profiles, {len(nets)} network profiles, {len(capacity)} capacity profiles')
