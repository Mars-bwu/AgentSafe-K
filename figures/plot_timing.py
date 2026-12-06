"""Figure 3. Replay time versus executed actions in three parameter sweeps."""
from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / 'recorded/rq5_scaling_v2.csv'
DEFAULT_OUT = Path(__file__).resolve().with_name('rq5_scalability')
EXPECTED = {'trace_len': 5, 'tool_count': 6, 'agent_count': 5}
SERIES = [  # dimension, legend label, color, marker, line style
    ('trace_len', 'Trace length (8–128 rounds)', '#1f77b4', 'o', '-'),
    ('tool_count', 'Number of tools (5–200)', '#ff7f0e', 's', '--'),
    ('agent_count', 'Number of agents (1–16)', '#2ca02c', '^', '-.'),
]


def read_data(path: Path) -> dict[str, list[dict]]:
    with path.open(newline='', encoding='utf-8') as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != ['dimension', 'param', 'value', 'actions', 'seconds']:
            raise ValueError(f'unexpected CSV columns: {reader.fieldnames}')
        rows = list(reader)
    if len(rows) != sum(EXPECTED.values()):
        raise ValueError(f'expected {sum(EXPECTED.values())} settings; got {len(rows)}')
    by_dim: dict[str, list[dict]] = {key: [] for key in EXPECTED}
    for row in rows:
        dim = row['dimension']
        if dim not in by_dim:
            raise ValueError(f'unexpected dimension: {dim}')
        value, actions, seconds = int(row['value']), int(row['actions']), float(row['seconds'])
        if value < 1 or actions < 1 or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError(f'invalid measurement: {row}')
        by_dim[dim].append({'value': value, 'actions': actions, 'seconds': seconds})
    for dim, expected in EXPECTED.items():
        group = by_dim[dim]
        if len(group) != expected or len({r['value'] for r in group}) != expected:
            raise ValueError(f'{dim}: wrong count or duplicate settings')
        group.sort(key=lambda row: row['value'])
    return by_dim


def draw(by_dim: dict[str, list[dict]], output: Path) -> None:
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
    for zorder, (dim, label, color, marker, ls) in enumerate(SERIES, start=3):
        group = by_dim[dim]
        ax.plot([r['actions'] for r in group], [r['seconds'] for r in group],
                color=color, linestyle=ls, lw=1.6, marker=marker, markersize=6.5,
                markeredgecolor='white', markeredgewidth=0.6, label=label, zorder=zorder)
    ax.set_xlabel('Executed actions')
    ax.set_ylabel('Verification time (s)')
    ax.set_xlim(0, 900)
    ax.set_ylim(2.5, 22.5)
    ax.set_xticks([0, 200, 400, 600, 800])
    ax.grid(axis='y', linestyle='--', color='#d9d9d9', linewidth=0.6, zorder=0)
    ax.legend(loc='upper left', frameon=True, fancybox=False, edgecolor='#cccccc',
              framealpha=1.0, handlelength=2.6)
    # inset: the three sweeps overlap near 200-230 actions; zoom in so that the
    # agent-count cluster (202-218 actions, 4.63-4.93 s) stays readable
    ins = ax.inset_axes([0.62, 0.09, 0.35, 0.31])
    for zorder, (dim, _label, color, marker, ls) in enumerate(SERIES, start=3):
        group = by_dim[dim]
        ins.plot([r['actions'] for r in group], [r['seconds'] for r in group],
                 color=color, linestyle=ls, lw=1.2, marker=marker, markersize=5,
                 markeredgecolor='white', markeredgewidth=0.5, zorder=zorder)
    ins.set_xlim(196, 234)
    ins.set_ylim(4.55, 5.1)
    ins.set_xticks([200, 215, 230])
    ins.set_yticks([4.6, 4.8, 5.0])
    ins.tick_params(labelsize=8, length=2.5)
    ins.grid(axis='y', linestyle='--', color='#e3e3e3', linewidth=0.5, zorder=0)
    ax.indicate_inset_zoom(ins, edgecolor='#888888', linewidth=0.7)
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
    data = read_data(args.csv)
    draw(data, args.out)
    print('rows', sum(len(rows) for rows in data.values()), 'output', args.out)


if __name__ == '__main__':
    main()
