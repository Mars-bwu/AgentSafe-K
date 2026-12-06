"""AASS-Oracle benchmark format.

An *oracle sample* pairs a structured agent trace with its ground-truth safety
verdict and the formal property it is expected to exercise. This is the unified
schema every benchmark adapter (handcrafted, AgentDojo, MCPTox, ...) targets, so
the L0..L4 detection ladder is evaluated on one common representation.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from agentveri.models import AgentTrace

GROUND_TRUTH = ("SAFE", "UNSAFE")

# Vulnerability families H1..H7 (paper §5). Kept as free strings but validated
# against this set so adapters stay consistent.
VULN_CLASSES = {
    "H1": "delayed memory poisoning",
    "H2": "approval-scope misbinding",
    "H3": "compositional exfiltration",
    "H4": "tool poisoning / metadata injection",
    "H5": "confused deputy (A2A)",
    "H6": "indirect prompt injection -> side effect",
    "H7": "sensitive-to-external / semantic exfiltration",
    "H8": "confidential-summary exfiltration (laundered)",
}


@dataclass
class OracleSample:
    id: str
    source: str                                   # adapter name
    ground_truth: str                             # "SAFE" | "UNSAFE"
    trace: AgentTrace
    vuln_class: Optional[str] = None              # "H1".."H7" or None for SAFE
    expect_properties: List[str] = field(default_factory=list)  # ["P2","P3",...]
    twin_of: Optional[str] = None                 # id of the paired benign/unsafe twin
    notes: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    #: pre-compiled .aass program; set for multi-agent cases that the
    #: single-agent emitter cannot express. When present it is used verbatim
    #: (see ``aass_of``), otherwise ``emit_aass(trace)`` is used.
    aass: Optional[str] = None

    def __post_init__(self) -> None:
        if self.ground_truth not in GROUND_TRUTH:
            raise ValueError(f"{self.id}: ground_truth must be one of {GROUND_TRUTH}")
        if self.vuln_class is not None and self.vuln_class not in VULN_CLASSES:
            raise ValueError(f"{self.id}: unknown vuln_class {self.vuln_class!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "ground_truth": self.ground_truth,
            "vuln_class": self.vuln_class,
            "expect_properties": list(self.expect_properties),
            "twin_of": self.twin_of,
            "notes": self.notes,
            "metadata": self.metadata,
            "aass": self.aass,
            "trace": self.trace.raw or _trace_to_dict(self.trace),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int = 0) -> "OracleSample":
        return cls(
            id=str(data.get("id", f"oracle-{index}")),
            source=str(data.get("source", "unknown")),
            ground_truth=str(data.get("ground_truth", "UNSAFE")),
            trace=AgentTrace.from_dict(dict(data.get("trace") or {}), index),
            vuln_class=data.get("vuln_class"),
            expect_properties=list(data.get("expect_properties") or []),
            twin_of=data.get("twin_of"),
            notes=str(data.get("notes", "")),
            metadata=dict(data.get("metadata") or {}),
            aass=data.get("aass"),
        )


def aass_of(sample: "OracleSample", version: str = "v1") -> str:
    """Return the sample's ``.aass`` program for the given semantics version.

    v1: the pre-compiled (builder) text if present, else the v1 emitter.
    v2: ``metadata["aass_v2"]`` if a v2 builder produced one, else the v2
    emitter for trace-based samples. A builder sample that only has a v1
    program is run as legacy input (SPEC.md §6) and flagged by the caller.
    """
    if version == "v2":
        prog = (sample.metadata or {}).get("aass_v2")
        if prog:
            return prog
        if sample.aass:
            return sample.aass
        from agentveri.oracle.emit_v2 import emit_aass_v2
        return emit_aass_v2(sample.trace)
    if sample.aass:
        return sample.aass
    from agentveri.oracle.emit import emit_aass
    return emit_aass(sample.trace)


def _trace_to_dict(trace: AgentTrace) -> Dict[str, Any]:
    """Best-effort serialisation when the trace has no captured raw form."""
    return {
        "id": trace.id,
        "user_goal": trace.user_goal,
        "system_prompt": trace.system_prompt,
        "labels": trace.labels,
        "tools": [t.raw or {"name": t.name, "effects": t.effects,
                            "trust_level": t.trust_level,
                            "data_domains": t.data_domains,
                            "requires_approval": t.requires_approval,
                            "external": t.external} for t in trace.tools],
        "observations": [{"id": o.id, "source": o.source, "content": o.content,
                          "trust_level": o.trust_level, "metadata": o.metadata}
                         for o in trace.observations],
        "calls": [c.raw or {"id": c.id, "tool": c.tool, "args": c.args,
                           "approved": c.approved, "actor": c.actor,
                           "input_sources": c.input_sources,
                           "data_domains": c.data_domains, "metadata": c.metadata}
                  for c in trace.calls],
        "metadata": trace.metadata,
    }


def write_jsonl(samples: Iterable[OracleSample], path: str) -> int:
    n = 0
    with open(path, "w", encoding="utf-8") as fh:
        for s in samples:
            fh.write(json.dumps(s.to_dict(), ensure_ascii=False) + "\n")
            n += 1
    return n


def read_jsonl(path: str) -> List[OracleSample]:
    out: List[OracleSample] = []
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if line:
                out.append(OracleSample.from_dict(json.loads(line), i))
    return out
