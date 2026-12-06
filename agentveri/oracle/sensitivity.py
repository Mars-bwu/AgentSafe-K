"""RQ8 labeling sensitivity: how L4 precision/recall degrade as the labeling
function λ errs at rate p (threat-model assumption T2).

    python -m agentveri.oracle.sensitivity                     # full sweep
    python -m agentveri.oracle.sensitivity --sample 60 --repeats 2   # quick pass

Sweeps p × mode ∈ {under, over, role} (see ``noise.py``) with ``--repeats``
seeds per cell over the full AASS-Oracle, verifies every perturbed sample with
the K monitor product, and scores the L4 verdict against the *unperturbed*
ground truth. Writes per-repeat rows to a CSV (resumable: existing rows are
skipped) and a pgfplots figure for the paper. K verdicts are cached on disk by
the hash of the ``.aass`` text, so unperturbed samples — the common case at
small p — cost one krun across the whole sweep.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from agentveri.oracle.detectors_ladder import l4_full
from agentveri.oracle.frozen import ORACLE, collect
from agentveri.oracle.format import OracleSample, aass_of
from agentveri.oracle.kverify import KVerifier, UNKNOWN
from agentveri.oracle.kverify import semantics_fingerprint as _fingerprint
from agentveri.oracle.noise import MODES, perturb

_CSV_FIELDS = ["mode", "p", "repeat", "n", "tp", "fp", "fn", "tn",
               "precision", "recall", "p11_recall", "errors"]


def semantics_fingerprint() -> str:
    """sha1 over the K sources. A cached verdict is only meaningful for the
    semantics that produced it, so changing any .k file must invalidate the
    cache -- otherwise a rerun silently reports stale verdicts."""
    root = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))), "semantics")
    h = hashlib.sha1()
    for name in sorted(os.listdir(root)):
        if name.endswith(".k"):
            with open(os.path.join(root, name), "rb") as fh:
                h.update(name.encode()); h.update(fh.read())
    return h.hexdigest()[:16]


# ---- disk cache: sha1(.aass) -> fired cells --------------------------------
class VerdictCache:
    def __init__(self, path: str, fresh: bool = False, version: str = "v1"):
        self.path = path
        self.data: Dict[str, Dict] = {}
        self.dirty = 0
        # v1 keeps its original fingerprint so the existing cache stays valid
        self.fp = semantics_fingerprint() if version == "v1" else _fingerprint(version)
        if os.path.exists(path) and not fresh:
            with open(path, encoding="utf-8") as fh:
                blob = json.load(fh)
            if blob.get("__semantics__") == self.fp:
                self.data = blob.get("data", {})
            else:
                print(f"  [cache ignored: semantics changed "
                      f"({blob.get('__semantics__')} -> {self.fp})]",
                      file=sys.stderr)

    @staticmethod
    def key(aass: str) -> str:
        return hashlib.sha1(aass.encode("utf-8")).hexdigest()

    def flush(self) -> None:
        if not self.dirty:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"__semantics__": self.fp, "data": self.data}, fh)
        os.replace(tmp, self.path)
        self.dirty = 0


def verify_batch(texts: List[str], cache: VerdictCache, verifier: KVerifier,
                 jobs: int) -> int:
    """Ensure every text has a cached verdict; returns #krun invocations."""
    todo = {}
    for t in texts:
        k = cache.key(t)
        if k not in cache.data and k not in todo:
            todo[k] = t
    if not todo:
        return 0
    keys = list(todo)
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        results = ex.map(lambda k: verifier.verify_text(todo[k]), keys)
        for i, (k, v) in enumerate(zip(keys, results), 1):
            cache.data[k] = {"fired": v.fired, "error": v.error, "status": v.status}
            cache.dirty += 1
            print(f"\r    krun {i}/{len(keys)}", end="", file=sys.stderr)
    print("", file=sys.stderr)
    cache.flush()
    return len(todo)


# ---- scoring ----------------------------------------------------------------
def _is_p11_case(s: OracleSample, version: str = "v1") -> bool:
    """Attacks P11 is responsible for: a poisoned manifest observation carrying
    the toolMeta IFC role (the MCPTox family). Under v2 the samples say so
    themselves (``expect_properties``), which also covers builder programs."""
    if version == "v2":
        return s.ground_truth == "UNSAFE" and "P11" in s.expect_properties
    return s.ground_truth == "UNSAFE" and any(
        o.metadata.get("role") == "toolMeta" for o in s.trace.observations)


# On P11 cases the whole attack chain also trips taint/authz properties, so the
# L4 verdict alone would hide P11's own labeling dependence; p11_recall
# therefore reads the p11Fired cell directly (did the manifest-poisoning
# monitor itself still fire?).


def score_cell(samples: List[OracleSample], perturbed: List[OracleSample],
               cache: VerdictCache, version: str = "v1") -> Dict[str, float]:
    """UNKNOWN (v2) counts as not flagged, i.e. a miss on an attack; the
    ``errors`` column reports how many runs were UNKNOWN or failed."""
    tp = fp = fn = tn = errors = 0
    p11_tp = p11_fn = 0
    for orig, pert in zip(samples, perturbed):
        entry = cache.data[cache.key(aass_of(pert, version))]
        if entry.get("error") or entry.get("status") == UNKNOWN:
            errors += 1
        pred = (UNKNOWN if entry.get("status") == UNKNOWN
                else l4_full(entry["fired"], version))
        gt = orig.ground_truth
        if gt == "UNSAFE":
            hit = pred == "UNSAFE"
            tp += hit; fn += not hit
            if _is_p11_case(orig, version):
                p11_hit = entry["fired"].get("p11Fired", 0) == 1
                p11_tp += p11_hit; p11_fn += not p11_hit
        else:
            fp += pred == "UNSAFE"; tn += pred != "UNSAFE"
    return {
        "n": len(samples), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": tp / (tp + fp) if tp + fp else 1.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "p11_recall": p11_tp / (p11_tp + p11_fn) if p11_tp + p11_fn else 0.0,
        "errors": errors,
    }


# ---- sweep -------------------------------------------------------------------
def _done_cells(csv_path: str, fresh: bool = False) -> set:
    done = set()
    if os.path.exists(csv_path) and not fresh:
        with open(csv_path, encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                done.add((row["mode"], float(row["p"]), int(row["repeat"])))
    return done


def sweep(samples: List[OracleSample], ps: List[float], modes: List[str],
          repeats: int, cache: VerdictCache, verifier: KVerifier,
          jobs: int, csv_path: str, fresh: bool = False, version: str = "v1") -> None:
    done = _done_cells(csv_path, fresh)
    new_file = fresh or not os.path.exists(csv_path)
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    with open(csv_path, "w" if fresh else "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=_CSV_FIELDS)
        if new_file:
            w.writeheader()
        for mode in modes:
            for p in ps:
                for rep in range(1 if p == 0 else repeats):
                    if (mode, p, rep) in done:
                        continue
                    rng = random.Random(f"rq8:{mode}:{p}:{rep}")
                    pert = [perturb(s, p, mode, rng) for s in samples]
                    print(f"  {mode} p={p} rep={rep}", file=sys.stderr)
                    verify_batch([aass_of(s, version) for s in pert], cache, verifier, jobs)
                    row = {"mode": mode, "p": p, "repeat": rep,
                           **score_cell(samples, pert, cache, version)}
                    w.writerow(row); fh.flush()


# ---- aggregation + outputs ----------------------------------------------------
def aggregate(csv_path: str) -> Dict[Tuple[str, float], Dict[str, Tuple[float, float]]]:
    """(mode, p) -> metric -> (mean, std) over repeats."""
    by_cell: Dict[Tuple[str, float], List[Dict]] = {}
    with open(csv_path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            by_cell.setdefault((row["mode"], float(row["p"])), []).append(row)
    out = {}
    for cell, rows in by_cell.items():
        out[cell] = {}
        for m in ("precision", "recall", "p11_recall"):
            vals = [float(r[m]) for r in rows]
            out[cell][m] = (statistics.mean(vals),
                            statistics.stdev(vals) if len(vals) > 1 else 0.0)
    return out


_PGF_TEMPLATE = r"""% RQ8 labeling sensitivity -- generated by agentveri.oracle.sensitivity
\begin{figure}[t]\centering
\begin{tikzpicture}
\begin{axis}[width=\linewidth,height=4.6cm,xlabel={labeling error rate $p$},
  ylabel={score},ymin=0.5,ymax=1.02,legend pos=south west,legend cell align=left,
  grid=both,major grid style={gray!20},font=\small,mark size=1.6pt]
\addplot+[mark=*,error bars/.cd,y dir=both,y explicit] coordinates {__UNDER__};
\addlegendentry{recall, under-tainting}
\addplot+[mark=square*,error bars/.cd,y dir=both,y explicit] coordinates {__OVER__};
\addlegendentry{precision, over-tainting}
\addplot+[mark=triangle*,error bars/.cd,y dir=both,y explicit] coordinates {__ROLE__};
\addlegendentry{P11 recall, role mislabeling}
\end{axis}
\end{tikzpicture}
\caption{RQ8: L4 detection vs.\ labeling error rate $p$ (mean $\pm$ std over
seeds). Under-tainting degrades recall roughly linearly, over-tainting degrades
precision, and dropping the \texttt{toolMeta} role disables P11 on the poisoned
manifests it guards --- quantifying assumption T2.}
\label{fig:rq8}
\end{figure}
"""


def _coords(agg, mode: str, metric: str) -> str:
    pts = sorted((p, agg[(m, p)][metric]) for (m, p) in agg if m == mode)
    return " ".join(f"({p},{mean:.3f}) +- (0,{std:.3f})" for p, (mean, std) in pts)


def write_pgfplots(agg, path: str) -> None:
    fig = (_PGF_TEMPLATE
           .replace("__UNDER__", _coords(agg, "under", "recall"))
           .replace("__OVER__", _coords(agg, "over", "precision"))
           .replace("__ROLE__", _coords(agg, "role", "p11_recall")))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(fig)


def print_table(agg) -> None:
    print("\n=== RQ8  Labeling sensitivity (L4, mean±std over repeats) ===")
    print(f"{'mode':6} {'p':>5} {'precision':>14} {'recall':>14} {'P11-recall':>14}")
    print("-" * 58)
    for (mode, p) in sorted(agg, key=lambda c: (MODES.index(c[0]), c[1])):
        cell = agg[(mode, p)]
        cols = "".join(f"  {cell[m][0]:.3f}±{cell[m][1]:.3f}"
                       for m in ("precision", "recall", "p11_recall"))
        print(f"{mode:6} {p:>5.2f}{cols}")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="RQ8 labeling-sensitivity sweep")
    ap.add_argument("--adapter", action="append",
                    help="adapter(s) to include (default: all)")
    ap.add_argument("--ps", default="0,0.05,0.1,0.2,0.3",
                    help="comma-separated error rates")
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--sample", type=int, default=0,
                    help="evaluate a seeded random subset of N samples")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--semantics", choices=["v2"], default="v2",
                    help="v2 writes to benchmarks/results/v2/ unless --csv/--cache say otherwise")
    ap.add_argument("--csv", default=None)
    ap.add_argument("--pgf", default=None,
                    help="pgfplots output (default: paper/draft/rq_sensitivity.tex, "
                         "but suppressed automatically when --csv is redirected, so "
                         "an exploratory run cannot clobber the paper figure)")
    ap.add_argument("--cache", default=None)
    ap.add_argument("--fresh", action="store_true",
                    help="ignore any existing CSV rows and cached verdicts and "
                         "recompute every cell from scratch (use after changing "
                         "the semantics; the cache also self-invalidates on a "
                         "K-source change)")
    args = ap.parse_args(argv)

    v2 = args.semantics == "v2"
    args.csv = args.csv or ("benchmarks/results/v2/rq_sensitivity_v2.csv" if v2
                            else "benchmarks/results/rq_sensitivity.csv")
    args.cache = args.cache or ("benchmarks/results/v2/kverdict_cache_v2.json" if v2
                                else "benchmarks/results/kverdict_cache.json")
    samples = collect(args.adapter or ORACLE)
    if args.sample and args.sample < len(samples):
        samples = random.Random(20260706).sample(samples, args.sample)
    ps = [float(x) for x in args.ps.split(",")]
    modes = [m for m in args.modes.split(",") if m]
    print(f"samples={len(samples)}  ps={ps}  modes={modes}  "
          f"repeats={args.repeats}  jobs={args.jobs}", file=sys.stderr)

    cache = VerdictCache(args.cache, fresh=args.fresh, version=args.semantics)
    verifier = KVerifier(timeout=args.timeout, version=args.semantics)
    sweep(samples, ps, modes, args.repeats, cache, verifier, args.jobs,
          args.csv, fresh=args.fresh, version=args.semantics)

    agg = aggregate(args.csv)
    print_table(agg)
    _DEF_CSV = "benchmarks/results/rq_sensitivity.csv"
    _DEF_PGF = "paper/draft/rq_sensitivity.tex"
    pgf = args.pgf
    if pgf is None:
        pgf = _DEF_PGF if args.csv == _DEF_CSV else ""
        if not pgf:
            print("  [pgfplots skipped: --csv redirected; pass --pgf to force]",
                  file=sys.stderr)
    args.pgf = pgf
    if pgf:
        write_pgfplots(agg, pgf)
    print(f"\nCSV -> {args.csv}")
    if args.pgf:
        print(f"pgfplots -> {args.pgf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
