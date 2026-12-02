#!/usr/bin/env python3
"""Validate retained public fixtures; no access to private provisioning."""
from pathlib import Path
import json,sys,subprocess
from matched_public import verify_baseline
root=Path(sys.argv[1])
for m in sorted((root/'fixtures').glob('*/metadata.json')):
    a=json.loads(m.read_text());d=m.parent
    verify_baseline(d/'public',(d/'pin.txt').read_text().strip(),d/'transcript',a['scheme'],a['q'],a['ids'])
for p in sorted((root/'runs').rglob('public-transcript')):
    d=p.parent;a=json.loads((d/'metrics.json').read_text());last=a['trials'][-1];q=last['q'];ids=last['ids'];t=d/f"trial-{len(a['trials'])-1:04}";pin=(p/'pin.txt').read_text().strip();s=a['scheme']
    if s=='coded': cmd=[sys.executable,'tests/coded_reference.py',p,pin,q,t/'message.bin',t/'signature.bin',*[t/f'first-{i}.bin' for i in ids]]
    elif s=='r2': cmd=[sys.executable,'tests/r2_reference.py',p,pin,t/'context.bin',t/'signature.bin',*[t/f'second-{i}.bin' for i in ids]]
    else:
        verify_baseline(p,pin,t,s,q,ids);continue
    subprocess.run(list(map(str,cmd)),check=True)
