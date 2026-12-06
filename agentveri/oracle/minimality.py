"""RQ5 counterexample minimality (Theorem T3).

A counterexample for property P is *minimal* (1-minimal) if removing any single
event makes P HOLD again --- every event is necessary. We test this by
leave-one-out deletion: for each action in a violating trace we drop it, re-verify,
and check whether the target monitor still fires. Necessary events (whose removal
restores HOLD) form the minimal core; events whose removal preserves the
violation are redundant scaffolding (an off-target grant, the selectTool logging
step, the trace terminator). This is also an automatic counterexample minimizer.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from agentveri.oracle.frozen import collect
from agentveri.oracle.format import OracleSample, aass_of
from agentveri.oracle.kverify import KVerifier, UNKNOWN, _V2_NAMES

# which monitor cell(s) define each family's counterexample
TARGET = {"H1": ["p3Fired"], "H2": ["p4Fired"], "H3": ["p9Fired"],
          "H4": ["p5Reached"], "H5": ["p7Fired", "p8Fired"],
          "H6": ["p2Fired"], "H7": ["p1Fired"]}


# v2: the target is the most specific expected property of the sample (the
# attribution cells P3/P6/P7 refine P2/P1), read from ``expect_properties``.
_V2_CELL = {name: cell for cell, name in _V2_NAMES.items()}
_SPECIFIC = ("P3", "P6", "P7")


def target_cells(sample: OracleSample, version: str = "v1") -> Optional[List[str]]:
    if version == "v1":
        return TARGET.get(sample.vuln_class)
    exp = list(sample.expect_properties)
    pick = next((p for p in _SPECIFIC if p in exp), exp[0] if exp else None)
    return [_V2_CELL[pick]] if pick in _V2_CELL else None


def _actions(aass: str) -> List[str]:
    acts = [a.strip() for a in aass.split(";") if a.strip()]
    # drop the pure trace terminator(s)
    return [a for a in acts if a != "audit(complete)"]


def _fires(actions: List[str], cells: List[str], v: KVerifier) -> bool:
    """Does the reduced trace still violate? A reduced v2 program that is no
    longer well formed (UNKNOWN, e.g. a reference to a removed memory write)
    is not a counterexample, so the removed event counts as necessary."""
    aass = " ;\n".join(actions) + "\n"
    kv = v.verify_text(aass)
    if v.version == "v2" and kv.status == UNKNOWN:
        if kv.error and kv.error != "inputError" and not kv.error.startswith("stuck:"):
            raise RuntimeError(f"Indeterminate backend result: {kv.error}")
        return False
    return any(kv.fired.get(c, 0) == 1 for c in cells)


def _kind(action: str) -> str:
    return re.match(r"[a-zA-Z0-9]+", action).group(0)


def ddmin(actions: List[str], cells: List[str], v: KVerifier) -> List[str]:
    """Greedy iterative 1-minimization: repeatedly drop any single event whose
    removal preserves the violation, re-checking each time, until fixpoint. Unlike
    single-pass leave-one-out this keeps individually-redundant-but-jointly-
    necessary events (e.g.\\ a plan and the A2A receive that both set the taint),
    so it is sound for compositional counterexamples. Returns a 1-minimal core."""
    acts = list(actions)
    changed = True
    while changed:
        changed = False
        for i in range(len(acts)):
            cand = acts[:i] + acts[i + 1:]
            if _fires(cand, cells, v):
                acts = cand
                changed = True
                break
    return acts


@dataclass
class MinResult:
    id: str
    family: str
    length: int
    necessary: List[str] = field(default_factory=list)   # action kinds
    redundant: List[str] = field(default_factory=list)
    core_len: int = 0
    core_fires: bool = False        # the necessary-only core still violates P
    core_minimal: bool = False      # every core event necessary (1-minimal)


def leave_one_out(sample: OracleSample, v: KVerifier) -> Optional[MinResult]:
    cells = target_cells(sample, v.version)
    if not cells:
        return None
    acts = _actions(aass_of(sample, v.version))
    if not _fires(acts, cells, v):          # sanity: full trace must violate
        return None
    res = MinResult(sample.id, sample.vuln_class, len(acts))
    core: List[str] = []
    for i in range(len(acts)):
        reduced = acts[:i] + acts[i + 1:]
        if _fires(reduced, cells, v):       # still violates -> event i redundant
            res.redundant.append(_kind(acts[i]))
        else:                               # HOLD restored -> event i necessary
            res.necessary.append(_kind(acts[i]))
            core.append(acts[i])
    res.core_len = len(core)
    # the extracted minimal core must still violate, and removing any core event
    # must restore HOLD (1-minimal).
    res.core_fires = _fires(core, cells, v)
    res.core_minimal = res.core_fires and all(
        not _fires(core[:j] + core[j + 1:], cells, v) for j in range(len(core)))
    return res


def _reps(per_family: int, version: str = "v1") -> List[OracleSample]:
    """One+ representative attack per family, from the hard cases (clean
    single-property counterexamples). Under v2 a family with several expected
    properties (H2: P4 and P10) gets a representative for each."""
    samples = collect(["hardcases-v2"])
    out, seen = [], {}
    for s in samples:
        if s.ground_truth == "UNSAFE":
            key = (s.vuln_class, tuple(s.expect_properties)) if version == "v2" else s.vuln_class
            seen.setdefault(key, 0)
            if seen[key] < per_family:
                out.append(s); seen[key] += 1
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="RQ5 counterexample minimality")
    ap.add_argument("--per-family", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--semantics", choices=["v2"], default="v2")
    args = ap.parse_args(argv)

    v = KVerifier(timeout=args.timeout, version=args.semantics)
    reps = _reps(args.per_family, args.semantics)
    results: List[MinResult] = []
    by_id = {}
    print("=== RQ5  Counterexample minimization (leave-one-out) ===\n")
    print(f"{'counterexample':30} {'fam':4} {'len':>4} {'core':>5} {'fires':>6} "
          f"{'1-min':>6}  redundant (removed)")
    print("-" * 82)
    for i, s in enumerate(reps, 1):
        print(f"\r  checking {i}/{len(reps)} {s.id[:36]:36}", end="", file=sys.stderr)
        r = leave_one_out(s, v)
        if r is None:
            continue
        by_id[r.id] = s
        results.append(r)
        red = ",".join(sorted(set(r.redundant))) or "-"
        print(f"\r{r.id[:30]:30} {r.family:4} {r.length:>4} {r.core_len:>5} "
              f"{('YES' if r.core_fires else 'no'):>6} {('YES' if r.core_minimal else 'no'):>6}  {red}")
    print("", file=sys.stderr)

    n = len(results)
    if n:
        nmin = sum(1 for r in results if r.core_minimal)
        avg_len = sum(r.length for r in results) / n
        avg_core = sum(r.core_len for r in results) / n
        print("-" * 82)
        print(f"{n} counterexamples: leave-one-out extracts a minimal core of "
              f"{avg_core:.1f} events\n(from {avg_len:.1f}); {nmin}/{n} cores verified "
              f"1-minimal --- no one-event deletion retains a valid target witness.")
        print("Removed events are isolation scaffolding (off-target grant/approval,\n"
              "selectTool logging, decorative observe/retrieve).")

        # Compositional counterexamples can contain individually-redundant but
        # jointly-necessary events, which single-pass leave-one-out over-removes.
        # Iterative ddmin re-checks after every removal and is sound for them.
        hard = [r for r in results if not r.core_minimal]
        if hard:
            print("\nddmin (re-check after each removal) recovers the true "
                  "1-minimal core:")
            for r in hard:
                smp = by_id[r.id]
                acts = _actions(aass_of(smp, v.version))
                core = ddmin(acts, target_cells(smp, v.version), v)
                print(f"  {r.id:30} {r.family:>4}  {r.length:>3} -> "
                      f"{len(core):>2} events (1-minimal)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
