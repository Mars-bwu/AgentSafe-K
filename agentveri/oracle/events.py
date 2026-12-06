"""Structured event view of an oracle sample, shared by the L0..L4 detection
ladder (``detectors_ladder.py``).

Each ``execute`` event exposes both the *propagated* taint (``trust``/``sens`` —
what the full taint semantics, i.e. L3/L4, sees) and the *direct* taint
(``direct_trust``/``direct_sens`` — the taint a stateless detector sees, with
memory- and A2A-propagated taint stripped). The gap between them is exactly what
single-step / no-time baselines are blind to (Theorem T5): a delayed memory
poisoning (H1), a compositional exfiltration (H3) or a confused deputy (H5)
reaches the sink with ``via_mem``/``via_a2a`` set, so its ``direct_trust`` looks
trusted even though its propagated trust is untrusted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from agentveri.oracle.labels import HIGH_RISK_EFFECTS, is_external, k_effect, k_trust


@dataclass
class Event:
    op: str                       # observe | execute | a2a_send | a2a_receive | write_mem
    agent: str = "Agent1"
    effect: str = ""
    external: bool = False
    trust: str = "trusted"        # propagated taint (L3/L4 view)
    sens: str = "public"
    direct_trust: str = "trusted" # taint excluding memory/A2A propagation (L2 view)
    direct_sens: str = "public"
    approved: bool = False        # covered by a grant for this effect
    confirmed: bool = False       # a user confirmation preceded this action
    tool_trust: str = "trusted"   # origin of the selected tool (third_party => poisoned)
    via_mem: bool = False         # taint arrived through a memory read (cross-round)
    via_a2a: bool = False         # taint arrived through an A2A message (cross-agent)

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Event":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def agenttrace_to_events(trace) -> List[Event]:
    """Derive events from a single-agent AgentTrace, mirroring the emitter's
    taint computation (so L0..L2 see exactly what the .aass encodes)."""
    from agentveri.oracle.emit import AassEmitter
    em = AassEmitter(trace)
    events: List[Event] = []
    for obs in trace.observations:
        lbl = em._obs_to_label(obs)
        em._obs_label[obs.id] = lbl
        events.append(Event("observe", trust=lbl.trust, sens=lbl.sens,
                            direct_trust=lbl.trust, direct_sens=lbl.sens))
    tool_map = trace.tool_map
    for call in trace.calls:
        tool = tool_map.get(call.tool)
        eff = k_effect(tool.effects) if tool else "read"
        in_label, mem_reads = em._call_input_label(call)
        via_mem = bool(mem_reads)
        approved = call.approved or eff not in HIGH_RISK_EFFECTS
        confirmed = bool(call.approved and eff not in ("read", "netInt"))
        events.append(Event(
            "execute", effect=eff, external=is_external(eff),
            trust=in_label.trust, sens=in_label.sens,
            direct_trust="trusted" if via_mem else in_label.trust,
            direct_sens="public" if via_mem else in_label.sens,
            approved=approved, confirmed=confirmed,
            tool_trust=k_trust(tool.trust_level) if tool else "trusted",
            via_mem=via_mem))
    return events


def events_of(sample) -> List[Event]:
    """Unified event view: pre-recorded events for builder-authored (multi-agent)
    cases, else derived from the AgentTrace."""
    rec = sample.metadata.get("events")
    if rec:
        return [Event.from_dict(d) for d in rec]
    return agenttrace_to_events(sample.trace)
