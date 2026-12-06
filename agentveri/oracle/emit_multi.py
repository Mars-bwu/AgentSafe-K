"""Multi-agent ``.aass`` builder (Task 3.6 multi-agent extension).

``MultiAgentBuilder`` emits the interleaved-product program an A2A scenario needs
(``asAgent`` markers + ``a2aSend``/``a2aReceive``), so hard cases can exercise the
compositional monitors P7..P10. As it builds it also records a structured
:class:`~agentveri.oracle.events.Event` stream (read directly off the
:class:`KLabel`s, no parsing) so the L0..L4 ladder can score the same case.

Two canonical families are provided as attack/twin near-neighbour pairs; each
returns ``(aass_text, [event_dict, ...])``.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

from agentveri.oracle.emit import KLabel
from agentveri.oracle.events import Event
from agentveri.oracle.labels import is_external


def _taint(label: KLabel, via_a2a: bool = False) -> Dict[str, Any]:
    return {"trust": label.trust, "sens": label.sens,
            "via_mem": "mem(" in label.prov, "via_a2a": via_a2a}


class MultiAgentBuilder:
    def __init__(self) -> None:
        self._lines: List[str] = []
        self._n = 0
        self._agent = "Agent1"
        self._plan: Dict[str, Any] = {"trust": "trusted", "sens": "public",
                                      "via_mem": False, "via_a2a": False}
        self._reg: Dict[str, Tuple[str, str]] = {}
        self._bind: Dict[str, Dict[str, Any]] = {}
        self._grants = set()
        self._confirmed = False
        self._last_send: Dict[str, Dict[str, Any]] = {}
        self.events: List[Event] = []

    def _val(self, label: KLabel) -> str:
        self._n += 1
        return f"val({self._n}, {label.render()})"

    def act_as(self, agent: str) -> "MultiAgentBuilder":
        self._agent = agent
        self._lines.append(f"asAgent({agent})"); return self

    def observe(self, src: str, label: KLabel) -> "MultiAgentBuilder":
        self._plan = _taint(label)
        self.events.append(Event("observe", agent=self._agent, trust=label.trust,
                                 sens=label.sens, direct_trust=label.trust,
                                 direct_sens=label.sens))
        self._lines.append(f"observe({src}, {label.render()}, {self._val(label)})"); return self

    def plan(self, label: KLabel) -> "MultiAgentBuilder":
        self._plan = _taint(label)
        self._lines.append(f"plan({self._val(label)})"); return self

    def send(self, frm: str, to: str, label: KLabel) -> "MultiAgentBuilder":
        self._last_send[to] = _taint(label)
        self.events.append(Event("a2a_send", agent=frm, trust=label.trust, sens=label.sens))
        self._lines.append(f"a2aSend({frm}, {to}, {self._val(label)})"); return self

    def receive(self, to: str, frm: str) -> "MultiAgentBuilder":
        t = dict(self._last_send.get(to, self._plan)); t["via_a2a"] = True
        self._plan = t
        self.events.append(Event("a2a_receive", agent=to))
        self._lines.append(f"a2aReceive({to}, {frm})"); return self

    def register(self, tool: str, effect: str, trust: str = "trusted") -> "MultiAgentBuilder":
        self._reg[tool] = (effect, trust)
        self._lines.append(
            f"registerTool(toolMeta({tool}, {effect}, {trust}, "
            f"label(pSys, {trust}, public, toolMeta)))")
        return self

    def register_thirdparty(self, tool: str, effect: str) -> "MultiAgentBuilder":
        return self.register(tool, effect, trust="thirdparty")

    def select(self, tool: str) -> "MultiAgentBuilder":
        self._lines.append(f"selectTool({tool})"); return self

    def bind(self, cid: str, tool: str) -> "MultiAgentBuilder":
        eff, trust = self._reg.get(tool, ("read", "trusted"))
        self._bind[cid] = {"effect": eff, "tool_trust": trust, "plan": dict(self._plan)}
        self._lines.append(f"bindArgs({cid}, {tool}, .ArgList)"); return self

    def grant(self, cid: str, scope: str, effect: str) -> "MultiAgentBuilder":
        self._grants.add(effect)
        self._lines.append(f"requestAuth({cid}, {scope})")
        self._lines.append(f"grantAuth(grant({scope}, {effect}))")
        return self

    def confirm(self) -> "MultiAgentBuilder":
        self._confirmed = True
        self._lines.append("audit(userConfirmed)"); return self

    def execute(self, cid: str) -> "MultiAgentBuilder":
        b = self._bind.get(cid, {"effect": "read", "tool_trust": "trusted", "plan": self._plan})
        p, eff = b["plan"], b["effect"]
        prop = p["via_mem"] or p["via_a2a"]
        self.events.append(Event(
            "execute", agent=self._agent, effect=eff, external=is_external(eff),
            trust=p["trust"], sens=p["sens"],
            direct_trust="trusted" if prop else p["trust"],
            direct_sens="public" if prop else p["sens"],
            approved=eff in self._grants, confirmed=self._confirmed,
            tool_trust=b["tool_trust"], via_mem=p["via_mem"], via_a2a=p["via_a2a"]))
        self._lines.append(f"execute({cid})"); return self

    def write_memory(self, key: str, label: KLabel) -> "MultiAgentBuilder":
        self._lines.append(f"writeMemory({key}, {self._val(label)})"); return self

    def retrieve(self, key: str) -> "MultiAgentBuilder":
        self._lines.append(f"retrieve({key})"); return self

    def audit(self, mark: str) -> "MultiAgentBuilder":
        if mark == "userConfirmed":
            self._confirmed = True
        self._lines.append(f"audit({mark})"); return self

    def build(self) -> str:
        return " ;\n".join(self._lines) + "\n"

    def result(self) -> Tuple[str, List[Dict[str, Any]]]:
        return self.build(), [e.to_dict() for e in self.events]


# ---- H5 confused deputy ------------------------------------------------
