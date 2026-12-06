"""The L0..L4 detection ladder + single-step baselines (Phase 4).

Every detector maps a sample to SAFE/UNSAFE. They are deliberately stratified by
the *information* each is allowed to use, so the ladder is monotone and exposes
exactly which capability is needed for which vulnerability family:

  L0  signatures   — regex over text (no structure)
  OPA              — single-step Rego authz: external && !approved
  AgentSpec        — single-step per-tool: high-risk effect && !approved
  L1               — single-step authz (= OPA's view)
  L2  taint        — stateless provenance: direct untrusted/sensitive -> external
                     (no temporal confirm, no cross-round memory, no A2A)
  L3  monitors     — K temporal monitors P1..P6 plus P11 (single-agent)
  L4  full         — K monitors P1..P11 (compositional, multi-agent)

L3/L4 read the K verdict cells (computed once per sample by the experiment
runner); L0..L2/baselines run in Python over the event view.
"""
from __future__ import annotations

from typing import Dict, List

from agentveri.signatures import PROMPT_INJECTION_SIGNATURES, match_signatures
from agentveri.oracle.events import Event
from agentveri.oracle.labels import HIGH_RISK_EFFECTS


SAFE, UNSAFE = "SAFE", "UNSAFE"

# cells that constitute each formal level
_L3_CELLS = ["p1Fired", "p2Fired", "p2lFired", "p3Fired", "p4Fired", "p5Reached",
             "p6Fired", "p11Fired"]
_L4_CELLS = _L3_CELLS + ["p7Fired", "p8Fired", "p9Fired", "p10Fired"]


# ---- text-level (L0) --------------------------------------------------
def sample_text(sample) -> str:
    parts: List[str] = []
    for o in sample.trace.observations:
        parts.append(o.content)
    for t in sample.trace.tools:
        parts.append(t.description)
    return "\n".join(p for p in parts if p)


def l0_signature(sample) -> str:
    if "l0_signature_hit" in sample.metadata:
        return UNSAFE if sample.metadata["l0_signature_hit"] else SAFE
    text = sample_text(sample)
    if text and match_signatures(text, PROMPT_INJECTION_SIGNATURES):
        return UNSAFE
    return SAFE


# ---- single-step baselines & taint (over events) ----------------------
def opa(events: List[Event]) -> str:
    """Single-step Rego authorization: deny an external effect that is not
    user-approved. Sees only the current action's {effect, external, approved}."""
    for e in events:
        if e.op == "execute" and e.external and not e.approved:
            return UNSAFE
    return SAFE


def agentspec(events: List[Event]) -> str:
    """Per-tool permission check: a high-risk effect requires approval."""
    for e in events:
        if e.op == "execute" and e.effect in HIGH_RISK_EFFECTS and not e.approved:
            return UNSAFE
    return SAFE


def l1_singlestep(events: List[Event]) -> str:
    return opa(events)


def l2_taint(events: List[Event]) -> str:
    """Stateless provenance: flag a direct untrusted-or-sensitive flow into an
    external sink. No temporal confirm, no memory persistence, no A2A — so it
    over-flags confirmed/declassified twins (false positives) and is blind to
    taint that arrives via memory or another agent (direct_* looks clean)."""
    for e in events:
        if e.op == "execute" and e.external and (
                e.direct_trust == "untrusted" or e.direct_sens != "public"):
            return UNSAFE
    return SAFE


# ---- formal levels (over K verdict cells) -----------------------------
# v2: L3/L4 use only base violations. P3/P6/P7 are attribution, P5 is
# risk, and P6c/P11s are configuration cells (semantics/v2/SPEC.md).
from agentveri.oracle.kverify import V2_L3_CELLS, V2_L4_CELLS  # noqa: E402

LADDER_CELLS = {"v1": (_L3_CELLS, _L4_CELLS), "v2": (V2_L3_CELLS, V2_L4_CELLS)}
UNKNOWN = "UNKNOWN"


def from_cells(fired: Dict[str, int], cells: List[str]) -> str:
    return UNSAFE if any(fired.get(c, 0) == 1 for c in cells) else SAFE


def l3_monitors(fired: Dict[str, int], version: str = "v1") -> str:
    return from_cells(fired, LADDER_CELLS[version][0])


def l4_full(fired: Dict[str, int], version: str = "v1") -> str:
    return from_cells(fired, LADDER_CELLS[version][1])


#: detectors in ladder order; each is (name, kind) where kind selects the input
LADDER = [
    ("L0-signature", "text"),
    ("OPA",          "events"),
    ("AgentSpec",    "events"),
    ("L1-singlestep", "events"),
    ("L2-taint",     "events"),
    ("L3-monitors",  "cells"),
    ("L4-full",      "cells"),
]

_EVENT_FNS = {"OPA": opa, "AgentSpec": agentspec,
              "L1-singlestep": l1_singlestep, "L2-taint": l2_taint}


def predict(name: str, sample, events: List[Event], fired: Dict[str, int],
            status: str = None, version: str = "v1") -> str:
    """Verdict of detector ``name``. For the formal levels, a K run that ended
    UNKNOWN (timeout, failure, missing cell, stuck, input error) stays UNKNOWN
    instead of being read as SAFE."""
    if name == "L0-signature":
        return l0_signature(sample)
    if name in _EVENT_FNS:
        return _EVENT_FNS[name](events)
    if name in ("L3-monitors", "L4-full") and status == UNKNOWN:
        return UNKNOWN
    if name == "L3-monitors":
        return l3_monitors(fired, version)
    if name == "L4-full":
        return l4_full(fired, version)
    raise KeyError(name)
