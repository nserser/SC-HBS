#!/usr/bin/env python3
"""Regenerate paper tables and analytical outputs without modifying archived data."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / 'experimental-evidence'
ACTIVE = ['reference', 'network', 'range', 'capacity', 'network-range']
ANALYSIS = ['resource_counts', 'comparative_counts', 'positioning_counts']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', required=True, type=Path, help='new output directory')
    p.add_argument('--runs', type=Path, help='complete fresh v0.8 run directory from run_paper.py all; no archived active data substitution')
    p.add_argument('--figure', action='store_true', help='also regenerate storage-regimes.pdf (requires matplotlib)')
    a = p.parse_args()
    out = a.out.resolve()
    runs = a.runs.resolve() if a.runs else None
    if runs:
        mf = runs / 'run-manifest.json'
        if not mf.is_file():
            p.error(f'missing run manifest: {mf}')
        m = json.loads(mf.read_text())
        if m.get('stage') != 'all' or m.get('status') != 'complete' or m.get('implementation') != 'v0.8':
            p.error('requires a completed all-stage v0.8 campaign')
        for folder in ('reference', 'h5', 'fixed8-new-h5', 'fixed8-new-h10', 'network-h5'):
            if not (runs / folder).is_dir():
                p.error(f'incomplete fresh campaign: missing {runs / folder}')
        for folder in ('reference', 'h5', 'fixed8-new-h5', 'fixed8-new-h10'):
            f = runs / folder / 'failures.json'
            if not f.is_file() or json.loads(f.read_text()) != []:
                p.error(f'missing or nonempty failure manifest: {f}')
    out.mkdir(parents=True, exist_ok=False)
    # The original generator's directory layout is kept intact in a temporary view.
    # Only the selected campaign directories are linked to fresh results.
    with tempfile.TemporaryDirectory(prefix='schbs-reproduce-') as name:
        tmp = Path(name)
        ev = tmp / 'experimental-evidence'
        ev.mkdir()
        shutil.copy2(EVIDENCE / 'generate_tables.py', ev / 'generate_tables.py')
        if runs:
            old = ev / 'inherited' / 'validation'
            old.mkdir(parents=True)
            role = old / 'role_initialization'
            role.mkdir()
            for f in ('reference', 'h5'):
                (role / f).symlink_to(runs / f, target_is_directory=True)
            for f in ('matching', 'dealer_arithmetic'):
                (old / f).symlink_to(EVIDENCE / 'inherited' / 'validation' / f, target_is_directory=True)
            new = ev / 'new'
            new.mkdir()
            for f in ('fixed8-new-h5', 'fixed8-new-h10', 'network-h5'):
                (new / f).symlink_to(runs / f, target_is_directory=True)
        else:
            for f in ('inherited', 'new'):
                (ev / f).symlink_to(EVIDENCE / f, target_is_directory=True)
        subprocess.run([sys.executable, str(ev / 'generate_tables.py')], check=True)
        shutil.copytree(tmp / 'tables', out / 'tables')
    (out / 'analysis').mkdir()
    for stem in ANALYSIS:
        cmd = [sys.executable, str(ROOT / 'analysis' / (stem + '.py'))]
        if a.figure and stem == 'positioning_counts':
            cmd += ['--figures']
        with (out / 'analysis' / (stem + '.txt')).open('wb') as f:
            subprocess.run(cmd, cwd=out, stdout=f, check=True)
    table_files = sorted((out / 'tables').glob('*.tex'))
    expected = sorted((ROOT / 'tables').glob('*.tex'))
    if len(table_files) != 11 or [f.name for f in table_files] != [f.name for f in expected]:
        raise RuntimeError('unexpected generated table inventory')
    if not runs:
        for f in table_files:
            assert f.read_bytes() == (ROOT / 'tables' / f.name).read_bytes(), f
    for stem in ANALYSIS:
        f = out / 'analysis' / (stem + '.txt')
        assert f.read_bytes() == (ROOT / 'analysis' / f.name).read_bytes(), f
    manifest = {
        'mode': 'fresh active campaigns; historical matching and arithmetic tables archived' if runs else 'archived evidence',
        'fresh_run_directory': str(runs) if runs else None,
        'reference_provenance': 'new v0.8 timings' if runs else 'archived v0.7 timings',
        'capacity_network_provenance': 'new v0.8 timings' if runs else 'archived v0.8 timings',
        'active_paper_table_bodies': [s + '.tex' for s in ACTIVE],
        'archived_table_bodies': (['sweep.tex', 'old-network.tex', 'arithmetic.tex'] if runs else [f.name for f in table_files]),
        'exact_archived_table_comparison': not bool(runs),
        'exact_analytical_comparison': True,
        'files_sha256': {str(f.relative_to(out)): hashlib.sha256(f.read_bytes()).hexdigest()
                         for f in sorted(out.rglob('*')) if f.is_file()},
    }
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print('PASS 11 table bodies and 3 analytical outputs; ' + ('fresh/archived provenance recorded' if runs else 'all match archived text byte-for-byte'))
    if a.figure:
        print('Generated figures/storage-regimes.pdf (PDF binary may differ by matplotlib/fonts/metadata).')


if __name__ == '__main__':
    main()
