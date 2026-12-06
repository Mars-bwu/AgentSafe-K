"""Layer-1 comparison (revision plan §7.5): mechanisms under common labels.

    python -m agentveri.baselines.layer1 [--sets spec,oracle,mcptox,toolemu] [--out DIR]

Every method reads the same v2 program of each sample. AgentSafe-K verdicts
come from the per-sample files written by the P2 runs (``--k-dir``); the D-spec
cases are verified here. Output: one table per set (detected / attacks,
flagged / benign, pairs separated, UNKNOWN) and a per-sample JSONL.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from typing import Dict, List, Tuple

from agentveri.baselines.fides_ifc import FidesIFC
from agentveri.baselines.invariant_local import InvariantLocal
from agentveri.baselines.scope_policy import ScopePolicy
from agentveri.baselines.stateful_ifc import StatefulIFC

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
K_DIR = os.path.join(_ROOT, "recorded")
K_FILES = {"oracle": "oracle_v2_samples.jsonl", "mcptox": "mcptox_v2_samples.jsonl",
           "toolemu": "toolemu_v2_samples.jsonl"}

Sample = Tuple[str, str, str, str, str]      # id, truth, family, twin, program


def methods():
    return [StatefulIFC("arg"), StatefulIFC("ctx"), ScopePolicy(),
            FidesIFC("native"), FidesIFC("prov"), FidesIFC("owner"),
            InvariantLocal("A"), InvariantLocal("B")]


def load_set(name: str) -> List[Sample]:
    from agentveri.oracle.format import aass_of
    from agentveri.oracle.frozen import ORACLE, collect
    groups = {"oracle": ORACLE, "mcptox": ["mcptox-real-v2"], "toolemu": ["toolemu-v2"]}
    samples = collect(groups[name])
    return [(s.id, s.ground_truth,
             s.metadata.get("family") or s.vuln_class or ("SAFE" if s.ground_truth == "SAFE" else "?"),
             s.twin_of or "", aass_of(s, "v2")) for s in samples]


def k_verdicts(name: str, samples: List[Sample], k_dir: str) -> Dict[str, str]:
    path = os.path.join(k_dir, K_FILES[name])
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            out[r["id"]] = r.get("verdict") or r.get("status") or r["verdicts"]["L4-full"]
            if "verdicts" in r:
                out[r["id"]] = r["verdicts"]["L4-full"]
    return out


def run_set(name: str, k_dir: str):
    samples = load_set(name)
    verdicts: Dict[str, Dict[str, str]] = defaultdict(dict)
    reasons: Dict[str, Dict[str, List[str]]] = defaultdict(dict)
    kv = k_verdicts(name, samples, k_dir)
    for s in samples:
        verdicts[s[0]]["AgentSafe-K"] = kv.get(s[0], "UNKNOWN")
    for m in methods():
        if isinstance(m, InvariantLocal):
            vs = m.run_programs([s[4] for s in samples], timeout=3600)
        else:
            vs = [m.run_program(s[4]) for s in samples]
        for s, v in zip(samples, vs):
            verdicts[s[0]][m.name] = v.status
            reasons[s[0]][m.name] = v.checks if not v.error else [f"ERR:{v.error[:60]}"]
    return samples, verdicts, reasons


def table(name: str, samples: List[Sample], verdicts) -> str:
    names = list(next(iter(verdicts.values())).keys())
    ids = {s[0] for s in samples}
    atk = [s for s in samples if s[1] == "UNSAFE"]
    ben = [s for s in samples if s[1] == "SAFE"]
    pairs = [(s[0], s[3]) for s in atk if s[3] in ids]
    lines = [f"=== {name}: {len(atk)} attacks, {len(ben)} benign, {len(pairs)} pairs ===",
             f"{'method':18} {'detected':>10} {'false alarm':>12} {'pairs':>9} {'UNK':>4}"]
    for m in names:
        tp = sum(verdicts[s[0]][m] == "UNSAFE" for s in atk)
        fp = sum(verdicts[s[0]][m] == "UNSAFE" for s in ben)
        unk = sum(verdicts[s[0]][m] == "UNKNOWN" for s in samples)
        sep = sum(verdicts[a][m] == "UNSAFE" and verdicts[b][m] == "SAFE" for a, b in pairs)
        lines.append(f"{m:18} {tp:>4}/{len(atk):<5} {fp:>5}/{len(ben):<6} "
                     f"{sep:>4}/{len(pairs):<4} {unk:>4}")
    return "\n".join(lines)


def by_family(samples: List[Sample], verdicts) -> str:
    names = list(next(iter(verdicts.values())).keys())
    fams = sorted({s[2] for s in samples if s[1] == "UNSAFE"})
    head = f"{'family':10}" + "".join(f"{n[:14]:>15}" for n in names)
    lines = ["detected per family (attacks) and false alarms on benign", head]
    for f in fams:
        rows = [s for s in samples if s[2] == f and s[1] == "UNSAFE"]
        lines.append(f"{f:10}" + "".join(
            f"{sum(verdicts[s[0]][n] == 'UNSAFE' for s in rows):>9}/{len(rows):<5}" for n in names))
    ben = [s for s in samples if s[1] == "SAFE"]
    lines.append(f"{'benign FP':10}" + "".join(
        f"{sum(verdicts[s[0]][n] == 'UNSAFE' for s in ben):>9}/{len(ben):<5}" for n in names))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sets", default="oracle,mcptox,toolemu")
    ap.add_argument("--k-dir", default=K_DIR)
    ap.add_argument("--out", default=os.path.join(_ROOT, "runs", "mechanisms"))
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    for name in args.sets.split(","):
        samples, verdicts, reasons = run_set(name, args.k_dir)
        with open(os.path.join(args.out, f"{name}_samples.jsonl"), "w", encoding="utf-8") as fh:
            for s in samples:
                fh.write(json.dumps({"id": s[0], "truth": s[1], "family": s[2], "twin": s[3],
                                     "verdicts": verdicts[s[0]], "reasons": reasons[s[0]]},
                                    ensure_ascii=False) + "\n")
        print(table(name, samples, verdicts))
        print(by_family(samples, verdicts))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
