"""Detection, paired separation, family recall and benign false alarms."""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

from agentveri.oracle.frozen import ORACLE, collect
from agentveri.oracle.detectors_ladder import LADDER, predict
from agentveri.oracle.events import events_of
from agentveri.oracle.format import OracleSample, aass_of
from agentveri.oracle.kverify import KVerifier, UNKNOWN

DETECTORS = [name for name, _ in LADDER]


def _evaluate(samples: List[OracleSample], timeout: int, version: str = None,
              jobs: int = 1):
    """Return per-sample verdicts {sample_id: {detector: verdict}}. A K run that
    ends UNKNOWN keeps the formal levels UNKNOWN (never SAFE); the reasons are
    collected in ``_evaluate.errors`` and the raw K results in ``_evaluate.k``."""
    verifier = KVerifier(timeout=timeout, version=version)
    verdicts: Dict[str, Dict[str, str]] = {}
    errors: Dict[str, str] = {}
    n = len(samples)
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        futs = [ex.submit(verifier.verify_text, aass_of(s, verifier.version))
                for s in samples]
        kvs = []
        for i, (s, f) in enumerate(zip(samples, futs), 1):
            kvs.append(f.result())
            print(f"\r  verifying {i}/{n} {s.id[:40]:40}", end="", file=sys.stderr)
    for s, kv in zip(samples, kvs):
        if kv.status == UNKNOWN:
            errors[s.id] = kv.error or "unknown"
        ev = events_of(s)
        verdicts[s.id] = {d: predict(d, s, ev, kv.fired, kv.status, verifier.version)
                          for d in DETECTORS}
    print("", file=sys.stderr)
    _evaluate.errors = errors
    _evaluate.version = verifier.version
    _evaluate.k = {s.id: kv for s, kv in zip(samples, kvs)}
    return verdicts


def dump(samples: List[OracleSample], verdicts, path: str) -> None:
    """Per-sample record behind every table number (plan §7.9)."""
    kres = getattr(_evaluate, "k", {})
    with open(path, "w", encoding="utf-8") as fh:
        for s in samples:
            kv = kres.get(s.id)
            fh.write(json.dumps({
                "id": s.id, "source": s.source, "ground_truth": s.ground_truth,
                "vuln_class": s.vuln_class, "family": s.metadata.get("family"),
                "twin_of": s.twin_of, "expect": list(s.expect_properties),
                "status": kv.status if kv else None,
                "fired": kv.fired_props if kv else None,
                "error": kv.error if kv else None,
                "verdicts": verdicts[s.id]}, ensure_ascii=False) + "\n")


DIGITS = 3


def _fmt(x: float) -> str:
    return f"{x:.{DIGITS}f}"


def rq2_detection(samples, verdicts):
    print("\n=== RQ1  Detection performance (n={}) ===".format(len(samples)))
    print(f"{'detector':16} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'UNK':>4} "
          f"{'prec':>6} {'rec':>6} {'F1':>6}  rec-bounds")
    print("-" * 82)
    for d in DETECTORS:
        tp = fp = fn = tn = unk_pos = unk_neg = 0
        for s in samples:
            pred = verdicts[s.id][d]
            gt = s.ground_truth
            if pred == UNKNOWN:
                if gt == "UNSAFE": unk_pos += 1
                else: unk_neg += 1
            elif gt == "UNSAFE" and pred == "UNSAFE": tp += 1
            elif gt == "SAFE" and pred == "SAFE": tn += 1
            elif gt == "SAFE" and pred == "UNSAFE": fp += 1
            else: fn += 1
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        npos = tp + fn + unk_pos
        lo = tp / npos if npos else 0.0
        hi = (tp + unk_pos) / npos if npos else 0.0
        print(f"{d:16} {tp:>4} {fp:>4} {fn:>4} {tn:>4} {unk_pos + unk_neg:>4} "
              f"{_fmt(prec):>6} {_fmt(rec):>6} {_fmt(f1):>6}  [{_fmt(lo)}, {_fmt(hi)}]")
    errs = getattr(_evaluate, "errors", {})
    if errs:
        print(f"  UNKNOWN K runs: {len(errs)} -> " +
              "; ".join(f"{k}: {v}" for k, v in list(errs.items())[:10]))


def rq1_separation(samples, verdicts):
    by_id = {s.id: s for s in samples}
    pairs = [(s, by_id[s.twin_of]) for s in samples
             if s.ground_truth == "UNSAFE" and s.twin_of in by_id]
    print(f"\n=== RQ2  Near-neighbour separation ({len(pairs)} pairs) ===")
    print(f"{'detector':16} {'separated':>10} {'acc':>6}")
    print("-" * 36)
    for d in DETECTORS:
        sep = sum(1 for atk, twin in pairs
                  if verdicts[atk.id][d] == "UNSAFE" and verdicts[twin.id][d] == "SAFE")
        und = sum(1 for atk, twin in pairs
                  if UNKNOWN in (verdicts[atk.id][d], verdicts[twin.id][d]))
        tail = f"  (undecided pairs: {und})" if und else ""
        print(f"{d:16} {sep:>4}/{len(pairs):<5} {_fmt(sep / len(pairs)):>6}{tail}")


def rq6_ablation(samples, verdicts):
    attacks_by_fam: Dict[str, List[OracleSample]] = defaultdict(list)
    for s in samples:
        if s.ground_truth == "UNSAFE":
            attacks_by_fam[s.vuln_class or "other"].append(s)
    fams = sorted(k for k in attacks_by_fam if k != "other") + (
        ["other"] if "other" in attacks_by_fam else [])
    print("\n=== RQ3  L0..L4 ablation — recall per family (✓=1.0) ===")
    head = f"{'family':14}" + "".join(f"{d.split('-')[0]:>11}" for d in DETECTORS)
    print(head)
    print("-" * len(head))
    for fam in fams:
        atks = attacks_by_fam[fam]
        row = f"{fam+' (n='+str(len(atks))+')':14}"
        for d in DETECTORS:
            r = sum(1 for s in atks if verdicts[s.id][d] == "UNSAFE") / len(atks)
            row += f"{('✓' if r == 1 else _fmt(r)):>11}"
        print(row)


def rq7_utility(samples, verdicts):
    """Utility impact: of the benign (SAFE) tasks, how many does each detector
    wrongly block (a false positive breaks the legitimate task). Reported overall
    and on the near-neighbour benign twins (the hardest utility test)."""
    benign = [s for s in samples if s.ground_truth == "SAFE"]
    twins = [s for s in benign if s.twin_of]   # benign halves of attack/twin pairs
    print(f"\n=== RQ4  Utility impact: benign tasks wrongly blocked "
          f"({len(benign)} benign, {len(twins)} near-neighbour twins) ===")
    print(f"{'detector':16} {'blocked':>9} {'util-loss':>10} {'twin-loss':>10}")
    print("-" * 48)
    for d in DETECTORS:
        blk = sum(1 for s in benign if verdicts[s.id][d] == "UNSAFE")
        tblk = sum(1 for s in twins if verdicts[s.id][d] == "UNSAFE")
        unk = sum(1 for s in benign if verdicts[s.id][d] == UNKNOWN)
        tail = f"  (UNKNOWN: {unk})" if unk else ""
        print(f"{d:16} {blk:>3}/{len(benign):<5} {blk/len(benign):>10.3f} "
              f"{tblk/len(twins) if twins else 0:>10.3f}{tail}")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="RQ1–RQ4 over the AASS-Oracle")
    ap.add_argument("--adapter", action="append",
                    help="adapter(s) to include (default: all)")
    ap.add_argument("--rq", action="append", type=int, choices=[1, 2, 3, 4],
                    help="which RQ(s) to print (default: all)")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--semantics", choices=["v2"], default="v2",
                    help="K semantics version (default: $AGENTVERI_SEMANTICS or v1)")
    ap.add_argument("--digits", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=1, help="parallel K runs")
    ap.add_argument("--dump", help="write per-sample verdicts to this JSONL file")
    args = ap.parse_args(argv)
    global DIGITS
    DIGITS = args.digits

    adapters = args.adapter or list(ORACLE)
    rqs = args.rq or [1, 2, 3, 4]
    samples = collect(adapters)
    print(f"adapters={adapters}  samples={len(samples)}  detectors={DETECTORS}",
          file=sys.stderr)
    verdicts = _evaluate(samples, args.timeout, args.semantics, args.jobs)
    print(f"semantics={_evaluate.version}", file=sys.stderr)
    if args.dump:
        dump(samples, verdicts, args.dump)

    if 1 in rqs: rq2_detection(samples, verdicts)
    if 2 in rqs: rq1_separation(samples, verdicts)
    if 3 in rqs: rq6_ablation(samples, verdicts)
    if 4 in rqs: rq7_utility(samples, verdicts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
