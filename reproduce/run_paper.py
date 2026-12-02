#!/usr/bin/env python3
"""Run paper workloads in isolated new directories; no archived measurements are overwritten."""
import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REF = ['aspen-stream', 'haystack-designated', 'r2', 'coded']
CAP = ['aspen', 'coded', 'r2', 'prawns', 'prawns-indexed', 'haystack']
NET = ['aspen-stream', 'coded', 'haystack-designated', 'r2']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', choices=['smoke', 'reference', 'capacity', 'network', 'all'])
    p.add_argument('--out', required=True, type=Path, help='new disposable output directory')
    p.add_argument('--arithmetic', choices=['reference', 'portable', 'avx2', 'gfni'], default='reference')
    p.add_argument('--direction', choices=['direct', 'factor'], default='direct')
    p.add_argument('--dry-run', action='store_true')
    a = p.parse_args()
    if a.arithmetic == 'reference' and a.direction == 'factor':
        p.error('factor requires batched arithmetic')
    out = a.out.resolve()
    if out.exists():
        p.error('output directory already exists; choose a fresh path')
    os.umask(0o077)
    stages = ['reference', 'capacity', 'network'] if a.stage == 'all' else [a.stage]
    env = dict(os.environ)
    env['PYTHONUNBUFFERED'] = '1'
    # Avoid overriding the provenance of the selected workspace.
    env.pop('SCHBS_BIN_DIR', None)
    env.pop('CARGO_TARGET_DIR', None)
    env['SCHBS_HASH_BACKEND'] = 'prefix'
    env['SCHBS_DEALER_ARITHMETIC'] = a.arithmetic
    env['SCHBS_DEALER_DIRECTION'] = a.direction
    commands = []
    checks = []
    def add(cwd, e, *cmd):
        commands.append((cwd, e, list(map(str, cmd))))
    def python(cwd, e, *cmd):
        add(cwd, e, sys.executable, *cmd)
    def build(cwd, e):
        add(cwd, e, 'cargo', 'build', '--offline', '--locked', '--release', '--workspace')
    build(ROOT, env)
    if 'reference' in stages:
        # Repeat the archived reference workload using the sole v0.8 workspace.
        python(ROOT, env, 'scripts/role_ablation.py', out/'h5', '--n', 8, '--height', 5, '--trials', 5, '--compact')
        python(ROOT, env, 'scripts/role_ablation.py', out/'reference', '--n', 40, '--height', 10, '--trials', 5, '--last-leaf', '--compact', '--schemes', *REF)
        python(ROOT, env, 'scripts/role_fixed_context.py', out/'reference', out/'fixed-context.json')
        python(ROOT, env, 'tests/role_public.py', out/'h5', out/'reference')
        checks.extend([(out/'h5', CAP, None), (out/'reference', REF, None)])
    if 'smoke' in stages:
        python(ROOT, env, 'scripts/matched_evaluate.py', out/'smoke', '--n', 4, '--height', 5, '--schemes', 'coded', 'r2', '--trials', 1, '--check-transcript')
        python(ROOT, env, 'tests/role_public.py', out/'smoke')
        checks.append((out/'smoke', ['coded', 'r2'], 1))
    if 'capacity' in stages:
        for h, schemes in [(5, CAP), (10, ['haystack'])]:
            dest = out/f'fixed8-new-h{h}'
            python(ROOT, env, 'scripts/matched_evaluate.py', dest, '--n', 8, '--height', h, '--schemes', *schemes, '--fixed-quorum', '--trials', 32, '--check-transcript')
            checks.append((dest, schemes, 32))
        python(ROOT, env, 'tests/role_public.py', out/'fixed8-new-h5', out/'fixed8-new-h10')
    if 'network' in stages:
        for scheme in NET:
            python(ROOT, env, 'scripts/paper_network.py', out/'network-h5'/scheme, '--scheme', scheme)
        python(ROOT, env, 'tests/role_public.py', out/'network-h5')
    manifest = {'stage': a.stage, 'platform': platform.platform(), 'python': sys.version,
        'implementation': 'v0.8', 'archived_reference_implementation': 'v0.7',
        'commands': [{'cwd': str(cwd), 'argv': cmd, 'SCHBS': {k:v for k,v in e.items() if k.startswith('SCHBS_')}} for cwd,e,cmd in commands],
        'status': 'planned'}
    if a.dry_run:
        print(json.dumps(manifest, indent=2)); return
    if not shutil.which('cargo') or not shutil.which('rustc'):
        p.error('trusted Rust/Cargo not found on PATH; see README.md')
    if not Path('/usr/bin/time').is_file():
        p.error('GNU time required at /usr/bin/time')
    if a.arithmetic in ('avx2', 'gfni'):
        flags = Path('/proc/cpuinfo').read_text().lower().split()
        if 'avx2' not in flags or (a.arithmetic == 'gfni' and 'gfni' not in flags):
            p.error('CPU lacks requested instructions; use --arithmetic portable or reference')
    out.mkdir(parents=True, exist_ok=False)
    mf = out/'run-manifest.json'
    manifest['status'] = 'running'
    manifest['toolchain'] = {name:subprocess.check_output([name, '--version'], text=True).strip() for name in ('cargo','rustc')}
    mf.write_text(json.dumps(manifest, indent=2)+'\n')
    try:
        for cwd, e, cmd in commands:
            print(f'[{cwd}] {shlex.join(cmd)}', flush=True)
            subprocess.run(cmd, cwd=cwd, env=e, check=True)
        for folder, schemes, trials in checks:
            if json.loads((folder/'failures.json').read_text()) != []:
                raise RuntimeError(f'failed configurations in {folder}/failures.json')
            for scheme in schemes:
                j = json.loads((folder/scheme/'metrics.json').read_text())
                if folder.name in ('h5','reference'):
                    modes = ['fresh', 'resident', 'compact', 'resident-compact']
                    if scheme in ('coded','r2'): modes.append('light')
                    if scheme == 'r2': modes.append('resident-reverify')
                    for mode in modes:
                        if sum(t.get('mode') == mode for t in j['trials']) != 5:
                            raise RuntimeError(f'unexpected mode count for {folder}/{scheme}/{mode}')
                if trials is not None:
                    expected = 2 if folder.name == 'fixed8-new-h5' and scheme == 'haystack' else trials
                    if len(j['trials']) != expected:
                        raise RuntimeError(f'unexpected trial count for {folder}/{scheme}')
        if 'network' in stages:
            for scheme in NET:
                j = json.loads((out/'network-h5'/scheme/'metrics.json').read_text())
                if len(j['trials']) != 12 or not all(t['independent_native_verified'] for t in j['trials']):
                    raise RuntimeError(f'incomplete network campaign for {scheme}')
        manifest['status'] = 'complete'
    except BaseException:
        manifest['status'] = 'failed or interrupted'
        raise
    finally:
        mf.write_text(json.dumps(manifest, indent=2)+'\n')
    print('PASS workload execution and manifest checks:', out)


if __name__ == '__main__':
    main()
