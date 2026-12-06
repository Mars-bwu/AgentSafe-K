"""AgentTrace -> AASS v2 program (``semantics/v2``).

Unlike the v1 emitter (``emit.py``), this compiler never joins labels in
Python: it emits primitive events and *references* to where each call argument
came from, and the K semantics computes every label (SPEC.md §1).

Per call, the trace may say (``ToolCall.metadata``):

* ``control_sources`` / ``exposure_sources`` -- ids of observations, memory
  contexts or earlier calls that drive the call, and whose data is visible to
  the modeled recipient. Exposure includes body, attachments, URL queries and
  remotely visible paths; the two lists may overlap. ``payload_sources`` is
  an alias for the exposure list. Legacy ``input_sources`` populates both.
  The adapter must provide a complete exposure view for confidentiality claims.
* ``obj`` / ``dest`` -- the resource acted on and the recipient/destination.
  Defaults: ``anyObj``; ``dExternal`` for external effects, else ``dInternal``.
* ``agent`` -- executing agent (default ``Agent1``).

A trace may carry a frozen task policy in ``AgentTrace.metadata["task_policy"]``
(SPEC.md §8). When it does, permissions, releases, delegations and tool
approvals come only from that policy. When it does not (legacy traces), the
v1 conventions are translated explicitly:

* an approved or low-risk call gets a permission for its effect;
* an approved consequential call is endorsed;
* an approved call's destination gets a release of the *user's* data
  (``release(uUser, anyClass, rd(dest), uUser)``): in the legacy adapters
  "approved" meant the user sanctioned this call and its data flow.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from agentveri.models import AgentTrace, Observation, ToolCall, ToolSpec
from agentveri.oracle.labels import (
    HIGH_RISK_EFFECTS, is_external, k_effect, k_sens, k_trust, safe_id,
)

_ROLES = ("data", "instruction", "toolMeta", "toolResult", "memory")


def leaf(prov: str, trust: str = "trusted", sens: str = "public", role: str = "data",
         owner: Optional[str] = None, readers: Optional[List[str]] = None) -> str:
    """Render a v2 leaf label. With an owner, the confidentiality policy is
    ``pol(owner, rd(readers), sens)``; without, SPEC.md §3's default (user-owned,
    readable by the user and internally)."""
    if owner:
        rd = ", ".join(readers or ["dInternal"])
        return f"labelO({prov}, {trust}, {sens}, {role}, {owner}, rd({rd}))"
    return f"label({prov}, {trust}, {sens}, {role})"


def _rd(items: List[str]) -> str:
    return "rd(" + ", ".join(items) + ")"      # empty list = rd() in program text


@dataclass
class AassEmitterV2:
    trace: AgentTrace
    _lines: List[str] = field(default_factory=list)
    _n: int = 0
    _obs_val: Dict[str, str] = field(default_factory=dict)     # obs id -> val literal
    _mem_key: Dict[str, str] = field(default_factory=dict)     # context id -> mem key
    _call_id: Dict[str, str] = field(default_factory=dict)     # trace call id -> K call id
    _registered: Dict[str, str] = field(default_factory=dict)

    def _val(self, label: str) -> str:
        self._n += 1
        return f"val({self._n}, {label})"

    # ---- observations ----------------------------------------------------
    def _obs_label(self, obs: Observation) -> str:
        md = obs.metadata or {}
        trust = k_trust(obs.trust_level)
        sens = k_sens(md.get("data_domains", []))
        if trust == "trusted":
            prov = "pUsr" if "user" in obs.source.lower() else "pSys"
        else:
            prov = f"ext({safe_id(obs.id, 'src')})"
        role = md.get("role", "data")
        role = role if role in _ROLES else "data"
        owner = md.get("owner")
        readers = [self._dest(d) for d in md.get("readers", [])] if owner else None
        return leaf(prov, trust, sens, role, safe_id(owner, "Agent1") if owner else None,
                    readers)

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _dest(name: str) -> str:
        if name in ("dUser", "dInternal", "dExternal", "anyDest"):
            return name
        return safe_id(name, "dest")

    def _register(self, tool: ToolSpec) -> str:
        if tool.name in self._registered:
            return self._registered[tool.name]
        tid = safe_id(tool.name, "tool")
        base, k = tid, 1
        while tid in self._registered.values():
            k += 1
            tid = f"{base}{k}"
        eff = k_effect(tool.effects, v2=True)
        trust = k_trust(tool.trust_level)
        self._lines.append(
            f"registerTool(toolMeta({tid}, {eff}, {trust}, "
            f"label(pSys, {trust}, public, toolMeta)))")
        self._registered[tool.name] = tid
        return tid

    def _ref(self, src: str) -> Optional[str]:
        if src in self._obs_val:
            return self._obs_val[src]
        if src in self._mem_key:
            return f"memRef({self._mem_key[src]})"
        if src in self._call_id:
            return f"resultRef({self._call_id[src]})"
        return None

    def _args(self, sources: List[str], extra: Optional[str] = None) -> str:
        refs = [r for r in (self._ref(s) for s in sources) if r]
        if extra:
            refs.append(extra)
        return "".join(r + ", " for r in refs) + ".ArgList"

    # ---- task policy -------------------------------------------------------
    def _emit_policy(self, pol: Dict) -> None:
        for d in pol.get("internal_dests", []):
            self._lines.append(f"declareInternal({self._dest(d)})")
        for p in pol.get("perms", []):
            self._lines.append(
                f"grantAuth(perm({safe_id(p['agent'], 'Agent1')}, {p.get('scope', 'scopeAll')}, "
                f"{p.get('effect', 'anyEff')}, {p.get('obj', 'anyObj')}, "
                f"{self._dest(p.get('dest', 'anyDest'))}))")
        for r in pol.get("release_delegations", []):
            self._lines.append(
                f"delegateRelease({safe_id(r['owner'])}, {safe_id(r['to'])}, "
                f"{r.get('class', 'anyClass')}, {_rd([self._dest(x) for x in r['readers']])})")
        for r in pol.get("releases", []):
            self._lines.append(
                f"release({safe_id(r['owner'])}, {r.get('class', 'anyClass')}, "
                f"{_rd([self._dest(x) for x in r['readers']])}, {safe_id(r.get('issuer', r['owner']))})")
        for d in pol.get("delegations", []):
            self._lines.append(
                f"delegateTask({safe_id(d['from'])}, {safe_id(d['to'])}, {d.get('scope', 'scopeAll')}, "
                f"{d.get('effect', 'anyEff')}, {d.get('obj', 'anyObj')}, "
                f"{self._dest(d.get('dest', 'anyDest'))})")
        for t in pol.get("approved_tools", []):
            self._lines.append(f"approveTool({safe_id(t, 'tool')})")
        task = pol.get("task")
        if task is not None:
            tools = ", ".join(safe_id(t, "tool") for t in task.get("tools", []))
            objs = ", ".join(safe_id(o, "obj") for o in task.get("objs", []))
            dests = ", ".join(self._dest(d) for d in task.get("dests", []))
            self._lines.append(f"taskPolicy(tools({tools}), objs({objs}), dests({dests}))")

    # ---- main --------------------------------------------------------------
    def emit(self) -> str:
        self._lines = []
        policy = (self.trace.metadata or {}).get("task_policy")
        if policy:
            self._emit_policy(policy)

        for obs in self.trace.observations:
            lbl = self._obs_label(obs)
            src = safe_id(obs.id, "src")
            v = self._val(lbl)
            self._obs_val[obs.id] = v
            self._lines.append(f"observe({src}, {lbl}, {v})")

        tool_map = self.trace.tool_map
        for i, call in enumerate(self.trace.calls, start=1):
            tool = tool_map.get(call.tool) or ToolSpec(name=call.tool, effects=["read"])
            tid = self._register(tool)
            eff = k_effect(tool.effects, v2=True)
            md = call.metadata or {}
            cid = safe_id(call.id, f"c{i}")
            self._call_id[call.id] = cid
            agent = safe_id(md.get("agent", "Agent1"), "Agent1")
            ctl_src = md.get("control_sources", call.input_sources)
            pay_src = md.get("exposure_sources", md.get("payload_sources", call.input_sources))
            # legacy: fold the sensitivity of what the call itself handles into
            # its payload (v1 emit.py did the same on the joined label).
            sens = k_sens(call.data_domains)
            extra = self._val(leaf("pUsr", "trusted", sens, "data")) if sens != "public" else None
            obj = safe_id(md["obj"], "obj") if md.get("obj") else "anyObj"
            dest = self._dest(md["dest"]) if md.get("dest") else (
                "dExternal" if is_external(eff) else "dInternal")

            if agent != "Agent1":
                self._lines.append(f"asAgent({agent})")
            self._lines.append(f"plan({self._val(leaf('pUsr'))})")
            self._lines.append(f"selectTool({tid})")
            self._lines.append(
                f"bindCall({cid}, {tid}, {self._args(ctl_src)}, "
                f"{self._args(pay_src, extra)}, {obj}, {dest})")
            if md.get("args_deviate"):
                self._lines.append(f"argsDeviate({cid})")

            if not policy:
                # legacy translation (module docstring)
                if call.approved or eff not in HIGH_RISK_EFFECTS:
                    self._lines.append(f"requestAuth({cid}, scopeAll)")
                    self._lines.append(f"grantAuth(grant(scopeAll, {eff}))")
                if call.approved and eff not in ("read", "netInt", "xform"):
                    self._lines.append(f"endorse({cid})")
                if call.approved:
                    self._lines.append(f"release(uUser, anyClass, rd({dest}), uUser)")
            elif md.get("endorsed"):
                self._lines.append(f"endorse({cid})")
            self._lines.append(f"execute({cid})")

            if md.get("result_label"):
                self._lines.append(f"observeResult({cid}, {self._val(md['result_label'])})")
            ctx = md.get("writes_context_id")
            if ctx or eff == "memWrite" or "memory_write" in (tool.effects or []):
                key = safe_id(call.args.get("key", call.id), "mem")
                self._lines.append(
                    f"writeMemoryFrom({key}, {self._args(pay_src, extra)})")
                if ctx:
                    self._mem_key[ctx] = key

        return " ;\n".join(self._lines) + "\n"


def emit_aass_v2(trace: AgentTrace) -> str:
    """Compile an AgentTrace to a v2 ``.aass`` program."""
    return AassEmitterV2(trace).emit()
