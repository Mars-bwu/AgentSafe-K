"""Plot the full fresh-K RQ8 labeling sensitivity sweep for the manuscript.

All 63 mode/rate/seed rows are required. The point at p=0 uses a single
unperturbed baseline; nonzero rates use five seeded runs. Error bars are
sample standard deviations, and all plotted values come from the supplied CSV.
"""
from __future__ import annotations

import argparse
import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / 'recorded/rq_sensitivity_v2.csv'
DEFAULT_OUT = Path(__file__).resolve().with_name('rq8_labeling_sensitivity')
PS = (0.0, 0.05, 0.1, 0.2, 0.3)
MODES = ('under', 'over', 'role')
CURVES = (
    ('under', 'recall', 'Recall (under-tainting)', '#1f77b4', 'o', '-'),
    ('over', 'precision', 'Precision (over-tainting)', '#ff7f0e', 's', '--'),
    ('role', 'p11_recall', r'$P_{11}$ recall (role errors)', '#2ca02c', '^', '-.'),
    ('role', 'recall', 'L4 recall (role errors)', '#d62728', 'D', ':'),
)


def read_data(path: Path) -> dict[tuple[str, float], list[dict[str, float]]]:
    groups: dict[tuple[str, float], list[dict[str, float]]] = defaultdict(list)
    seen = set()
    with path.open(newline='', encoding='utf-8') as fh:
        reader = csv.DictReader(fh)
        expected = ['mode', 'p', 'repeat', 'n', 'tp', 'fp', 'fn', 'tn',
                    'precision', 'recall', 'p11_recall', 'errors']
        if reader.fieldnames != expected:
            raise ValueError(f'unexpected CSV columns: {reader.fieldnames}')
        for row in reader:
            mode, p, rep = row['mode'], float(row['p']), int(row['repeat'])
            if mode not in MODES or p not in PS or (mode, p, rep) in seen:
                raise ValueError(f'unexpected or duplicate setting: {mode}, {p}, {rep}')
            if int(row['n']) != 225 or int(row['errors']) != 0:
                raise ValueError(f'incomplete or failed K run: {row}')
            seen.add((mode, p, rep))
            values = {key: float(row[key]) for key in ('precision', 'recall', 'p11_recall')}
            if any(not math.isfinite(v) or not 0 <= v <= 1 for v in values.values()):
                raise ValueError(f'invalid metric: {row}')
            groups[(mode, p)].append(values)
    if len(seen) != 63:
        raise ValueError(f'expected 63 rows; got {len(seen)}')
    for mode in MODES:
        for p in PS:
            expected_count = 1 if p == 0 else 5
            if len(groups[(mode, p)]) != expected_count:
                raise ValueError(f'{mode}, p={p}: expected {expected_count} rows')
    return groups


def draw(groups: dict, output: Path) -> None:
    # same style as plot_rq5_scalability.py (the two figures sit side by side)
    mpl.rcParams.update({
        'font.family': 'serif',
        'font.serif': ['Times New Roman', 'Liberation Serif', 'TeX Gyre Termes', 'Nimbus Roman',
                       'Nimbus Roman No9 L', 'DejaVu Serif'],
        'mathtext.fontset': 'stix',
        'font.size': 10,
        'axes.labelsize': 11,
        'xtick.labelsize': 9.5,
        'ytick.labelsize': 9.5,
        'legend.fontsize': 9,
        'axes.linewidth': 0.8,
        'xtick.direction': 'in',
        'ytick.direction': 'in',
        'xtick.top': True,
        'ytick.right': True,
        'svg.fonttype': 'none',
        'pdf.fonttype': 42,
    })
    fig, ax = plt.subplots(figsize=(4.4, 3.7), facecolor='white')
    for z, (mode, metric, label, color, marker, linestyle) in enumerate(CURVES, start=3):
        means = [statistics.mean(r[metric] for r in groups[(mode, p)]) for p in PS]
        stds = [statistics.stdev(r[metric] for r in groups[(mode, p)])
                if p else 0 for p in PS]
        ax.errorbar(PS, means, yerr=stds, color=color, label=label,
                    linestyle=linestyle, lw=1.6, marker=marker, markersize=6,
                    markeredgecolor='white', markeredgewidth=0.6,
                    elinewidth=0.9, capsize=2.5, capthick=0.9, zorder=z)
    ax.set_xlim(-0.012, 0.318)
    ax.set_ylim(0.30, 1.06)
    ax.set_xticks(PS, ['0', '0.05', '0.10', '0.20', '0.30'])
    ax.set_yticks((0.4, 0.6, 0.8, 1.0))
    ax.set_xlabel(r'Labeling error rate $p$')
    ax.set_ylabel('Score')
    ax.grid(axis='y', linestyle='--', color='#d9d9d9', linewidth=0.6, zorder=0)
    ax.legend(loc='lower left', frameon=True, fancybox=False, edgecolor='#cccccc',
              framealpha=1.0, handlelength=2.6)
    fig.tight_layout()
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output.with_suffix('.pdf'), facecolor='white')
    fig.savefig(output.with_suffix('.svg'), facecolor='white')
    fig.savefig(output.with_suffix('.tiff'), dpi=600, facecolor='white')
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--csv', type=Path, default=DEFAULT_CSV)
    parser.add_argument('--out', type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    draw(read_data(args.csv), args.out)
    print('63 rows plotted from', args.csv, 'to', args.out)


if __name__ == '__main__':
    main()
