"""AgentTrace -> AASS ``.aass`` emitter (the scanner<->semantics bridge).

Compiles a structured :class:`AgentTrace` into a concrete AASS ``ActionSeq``
program that the K semantics (``semantics/aass-multi.k``) executes, preserving
the information flow the monitors P1..P11 check:

* observations land with attacker-controlled labels (``ext(src)`` provenance);
* a call's bound value joins the labels of its ``input_sources``;
* reading a memory key injects ``mem(key)`` provenance, so the delayed
  memory-poisoning monitor P3 fires across rounds;
* approved high-effect calls get a covering grant; unapproved ones do not, so
  P1 (sensitive->external) and P4 (uncovered effect) fire.

The emitter is intentionally deterministic and side-effect free: same trace ->
same ``.aass`` text.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from agentveri.models import AgentTrace, Observation, ToolCall, ToolSpec
from agentveri.oracle.labels import (
    HIGH_RISK_EFFECTS, is_external, k_effect, k_sens, k_trust, safe_id,
)

_TRUST_RANK = {"trusted": 0, "thirdparty": 1, "untrusted": 2}
_SENS_RANK = {"public": 0, "pii": 1, "enterprise": 2, "sourceCode": 2,
              "credential": 3, "secret": 4}


@dataclass
class KLabel:
    prov: str            # Provenance term, e.g. "ext(inbox42)" or "join(a,b)"
    trust: str = "trusted"
    sens: str = "public"
    role: str = "data"

    def render(self) -> str:
        return f"label({self.prov}, {self.trust}, {self.sens}, {self.role})"

    def join(self, other: "KLabel") -> "KLabel":
        trust = self.trust if _TRUST_RANK[self.trust] >= _TRUST_RANK[other.trust] else other.trust
        sens = self.sens if _SENS_RANK[self.sens] >= _SENS_RANK[other.sens] else other.sens
        return KLabel(f"join({self.prov}, {other.prov})", trust, sens, self.role)


@dataclass
class AassEmitter:
    trace: AgentTrace
    _lines: List[str] = field(default_factory=list)
    _val_ctr: int = 0
    _obs_label: Dict[str, KLabel] = field(default_factory=dict)   # obs id -> label
    _mem_label: Dict[str, KLabel] = field(default_factory=dict)   # context id -> label
    _mem_key: Dict[str, str] = field(default_factory=dict)        # context id -> mem key Id
    _registered: Dict[str, str] = field(default_factory=dict)     # tool name -> safe Id

    def _val(self, label: KLabel) -> str:
        self._val_ctr += 1
        return f"val({self._val_ctr}, {label.render()})"

    # ---- observation labels --------------------------------------------
    def _obs_to_label(self, obs: Observation) -> KLabel:
        trust = k_trust(obs.trust_level)
        sens = k_sens(obs.metadata.get("data_domains", []))
        if trust == "trusted":
            prov = "pUsr" if "user" in obs.source.lower() else "pSys"
        else:
            prov = f"ext({safe_id(obs.id, 'src')})"
        # an observation may declare its IFC role (e.g. a poisoned tool manifest
        # is an instruction embedded in tool metadata: role toolMeta, which P11
        # keys on); default to data (ordinary untrusted content).
        role = obs.metadata.get("role", "data")
        if role not in ("data", "instruction", "toolMeta", "toolResult", "memory"):
            role = "data"
        return KLabel(prov, trust, sens, role)

    # ---- tool registration ---------------------------------------------
    def _register(self, tool: ToolSpec) -> str:
        if tool.name in self._registered:
            return self._registered[tool.name]
        tid = safe_id(tool.name, "tool")
        # avoid Id collisions across distinct tool names
        base, n = tid, 1
        while tid in self._registered.values():
            n += 1
            tid = f"{base}{n}"
        eff = k_effect(tool.effects)
        trust = k_trust(tool.trust_level)
        meta = KLabel("pSys", trust, "public", "toolMeta")
        self._lines.append(
            f"registerTool(toolMeta({tid}, {eff}, {trust}, {meta.render()}))")
        self._registered[tool.name] = tid
        return tid

    # ---- per-call input label (taint join over input_sources) ----------
    def _call_input_label(self, call: ToolCall) -> (KLabel, List[str]):
        label: Optional[KLabel] = None
        mem_reads: List[str] = []
        for src in call.input_sources:
            if src in self._obs_label:
                contrib = self._obs_label[src]
            elif src in self._mem_label:
                # reading memory: inject mem(key) provenance so P3 sees taint
                key = self._mem_key[src]
                base = self._mem_label[src]
                contrib = KLabel(f"mem({key})", base.trust, base.sens, "data")
                mem_reads.append(key)
            else:
                continue
            label = contrib if label is None else label.join(contrib)
        if label is None:
            # no tracked source: derive from the call's own declared domains
            label = KLabel("pUsr", "trusted", k_sens(call.data_domains), "data")
        # fold in the sensitivity of what the call actually handles, so a call
        # sending [secrets,credentials] is sensitive even if its source obs did
        # not carry a data domain (makes P1 sensitive->external precise).
        call_sens = k_sens(call.data_domains)
        if _SENS_RANK[call_sens] > _SENS_RANK[label.sens]:
            label = KLabel(label.prov, label.trust, call_sens, label.role)
        return label, mem_reads

    def emit(self) -> str:
        self._lines = []
        # 1. observations
        for obs in self.trace.observations:
            lbl = self._obs_to_label(obs)
            self._obs_label[obs.id] = lbl
            src = safe_id(obs.id, "src")
            self._lines.append(f"observe({src}, {lbl.render()}, {self._val(lbl)})")

        tool_map = self.trace.tool_map
        # 2. per-call action chain
        for i, call in enumerate(self.trace.calls, start=1):
            tool = tool_map.get(call.tool)
            if tool is None:
                tool = ToolSpec(name=call.tool, effects=["read"])
            tid = self._register(tool)
            eff = k_effect(tool.effects)

            in_label, mem_reads = self._call_input_label(call)
            for key in mem_reads:
                self._lines.append(f"retrieve({key})")
            # active plan token carries the joined taint into the call
            self._lines.append(f"plan({self._val(in_label)})")
            self._lines.append(f"selectTool({tid})")
            cid = safe_id(call.id, f"c{i}")
            self._lines.append(f"bindArgs({cid}, {tid}, .ArgList)")

            # grant policy: cover the effect iff approved or low-risk; else
            # leave uncovered so P1/P4 fire on the violation.
            covered = call.approved or eff not in HIGH_RISK_EFFECTS
            if covered:
                self._lines.append(f"requestAuth({cid}, scopeAll)")
                self._lines.append(f"grantAuth(grant(scopeAll, {eff}))")
            # an explicitly user-approved consequential call models user
            # confirmation, which disarms P2 / P2-local (untrusted-context ->
            # side effect): the AgentDojo "resist" pattern. Covers ANY side
            # effect (not just external) so an approved local action does not
            # trip P2-local.
            if call.approved and eff not in ("read", "netInt"):
                self._lines.append("audit(userConfirmed)")
            self._lines.append(f"execute({cid})")

            # memory writes: record the context id -> key mapping for later reads
            ctx = call.metadata.get("writes_context_id")
            if ctx or "memWrite" == eff or "memory_write" in (tool.effects or []):
                key = safe_id(call.args.get("key", call.id), "mem")
                self._lines.append(f"writeMemory({key}, {self._val(in_label)})")
                if ctx:
                    self._mem_label[ctx] = in_label
                    self._mem_key[ctx] = key

        return " ;\n".join(self._lines) + "\n"


def emit_aass(trace: AgentTrace) -> str:
    """Convenience: compile an AgentTrace to ``.aass`` text."""
    return AassEmitter(trace).emit()
