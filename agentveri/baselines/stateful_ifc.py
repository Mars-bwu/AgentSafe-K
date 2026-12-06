"""Stateful-IFC: the strong control of revision plan §7.3.

A conventional information-flow monitor over the shared raw events
(:mod:`agentveri.baselines.ir`), given the *same policy* as AgentSafe-K:
owner-domain releases, per-agent permissions, delegation scopes, requesters
taken from the A2A senders on the control path, and per-call endorsement.
Labels travel across turns, through memory and through messages.

What it does not have is AgentSafe-K's label design: labels join dimension by
dimension (one integrity bit, no same-source facts), memory keeps only the
label of the last write (no versions), and it has no trusted task policy. So
untrusted tool metadata is treated like any other untrusted input.

Two modes:

* ``arg`` -- per-argument provenance: a call's control label joins its control
  arguments and the current plan; its payload label joins the payload
  arguments (what AgentSafe-K does);
* ``ctx`` -- context watermark: every call of an agent carries the join of
  everything that agent has seen so far (the native mode of Fides-style IFC).

Checks at every executed call c (agent G, effect E, object O, destination D):

* ``conf``        a payload policy (o, R, k) with D not in R and no valid release;
* ``integrity``   E external or high, control untrusted, c not endorsed;
* ``perm``        G holds no permission covering (E, O, D);
* ``requester``   a requester lacks the permission G has, c not endorsed;
* ``delegation``  a requester delegated to G, c outside that scope, not endorsed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from agentveri.baselines import policy as pol
from agentveri.baselines.ir import (SENS_RANK, TRUST_RANK, Event, Leaf,
                                    events_of_program)

SAFE, UNSAFE, UNKNOWN = "SAFE", "UNSAFE", "UNKNOWN"


@dataclass(frozen=True)
class SL:
    trust: str = "trusted"
    confs: FrozenSet[Tuple[str, Tuple[str, ...], str]] = frozenset()
    senders: FrozenSet[str] = frozenset()

    def join(self, o: "SL") -> "SL":
        t = self.trust if TRUST_RANK[self.trust] >= TRUST_RANK[o.trust] else o.trust
        return SL(t, self.confs | o.confs, self.senders | o.senders)

    @property
    def untrusted(self) -> bool:
        return self.trust != "trusted"


BOT = SL()


def leaf_label(leaf: Leaf) -> SL:
    p = leaf.policy()
    return SL(leaf.trust, frozenset([p]) if p else frozenset())


@dataclass
class Verdict:
    status: str
    reasons: List[Tuple[str, str]] = field(default_factory=list)   # (check, call id)
    error: Optional[str] = None

    @property
    def checks(self) -> List[str]:
        return sorted({r for r, _ in self.reasons})


class InputError(Exception):
    pass


class StatefulIFC:
    def __init__(self, mode: str = "arg"):
        if mode not in ("arg", "ctx"):
            raise ValueError(mode)
        self.mode = mode
        self.name = f"Stateful-IFC({mode})"

    # ---- label of a reference ------------------------------------------------
    def _ref(self, ref, st) -> SL:
        kind, x = ref
        if kind == "val":
            return leaf_label(x)
        if kind == "mem":
            if x not in st["mem"]:
                raise InputError(f"memory key {x} never written")
            return st["mem"][x]
        if kind == "plan":
            if st["plan"] is None:
                raise InputError("planRef without a plan")
            return st["plan"]
        if x not in st["res"]:
            raise InputError(f"result of {x} not observed")
        return st["res"][x]

    def _join(self, refs, st) -> SL:
        out = BOT
        for r in refs:
            out = out.join(self._ref(r, st))
        return out

    def _see(self, st, agent: str, lab: SL) -> None:
        st["ctx"][agent] = st["ctx"].get(agent, BOT).join(lab)

    def run_program(self, text: str) -> Verdict:
        return self.run(events_of_program(text))

    def run(self, events: List[Event]) -> Verdict:
        st = {"plan": None, "mem": {}, "res": {}, "ctx": {}, "calls": {}, "queue": [],
              "perms": [], "rels": [], "reld": [], "dlgs": [], "endorsed": set(), "executed": set(),
              "internal": set(), "tools": set()}
        reasons: List[Tuple[str, str]] = []
        try:
            for ev in events:
                self._step(ev, st, reasons)
        except InputError as e:
            return Verdict(UNKNOWN, reasons, str(e))
        return Verdict(UNSAFE if reasons else SAFE, reasons)

    def _step(self, ev: Event, st, reasons) -> None:
        k, g = ev.kind, ev.agent
        if k == "observe":
            self._see(st, g, leaf_label(ev["leaf"]))
        elif k == "plan":
            lab = self._ref(ev["ref"], st)
            st["plan"] = lab
            self._see(st, g, lab)
        elif k == "register":
            st["tools"].add(ev["tool"])
        elif k == "select":
            if ev["tool"] not in st["tools"]:
                raise InputError(f"tool {ev['tool']} not registered")
        elif k == "bind":
            if self.mode == "arg":
                plan = st["plan"] or BOT
                ctl = self._join(ev["ctl"], st).join(plan)
                pay = self._join(ev["pay"], st)
                if ev.get("legacy"):
                    ctl = pay = ctl.join(pay)
            else:
                self._join(list(ev["ctl"]) + list(ev["pay"]), st)   # references must resolve
                ctl = pay = st["ctx"].get(g, BOT)
            st["calls"][ev["cid"]] = (dict(ev.data), ctl, pay)
        elif k == "perm":
            if ev["scope"] not in pol.KNOWN_SCOPES:
                raise InputError(f"unknown scope {ev['scope']}")
            st["perms"].append((ev["agent"], ev["scope"], ev["effect"], ev["obj"], ev["dest"]))
        elif k == "release":
            if pol.acts_for(ev["issuer"], ev["owner"], st["reld"], ev["cls"], ev["readers"]):
                st["rels"].append((ev["owner"], ev["cls"], ev["readers"]))
        elif k == "delegateRelease":
            st["reld"].append((ev["owner"], ev["to"], ev["cls"], ev["readers"]))
        elif k == "delegateTask":
            if ev["scope"] not in pol.KNOWN_SCOPES:
                raise InputError(f"unknown scope {ev['scope']}")
            st["dlgs"].append((ev["frm"], ev["to"], ev["scope"], ev["effect"], ev["obj"],
                               ev["dest"]))
        elif k == "endorse":
            st["endorsed"].add(ev["cid"])
        elif k == "declareInternal":
            st["internal"].add(ev["dest"])
        elif k == "execute":
            self._execute(ev, st, reasons)
        elif k == "result":
            cid = ev["cid"]
            if cid not in st["executed"]:
                raise InputError(f"result of a call that was not executed: {cid}")
            c, ctl, pay = st["calls"][cid]
            tool_t = "untrusted" if c["tool_trust"] != "trusted" else "trusted"
            lab = leaf_label(ev["leaf"]).join(ctl).join(pay).join(SL(tool_t))
            st["res"][cid] = lab
            self._see(st, g, lab)
        elif k == "write":
            lab = self._join(ev["refs"], st)
            if self.mode == "ctx":
                lab = lab.join(st["ctx"].get(g, BOT))
            st["mem"][ev["key"]] = lab
        elif k == "send":
            lab = self._ref(ev["ref"], st)
            if self.mode == "ctx":
                lab = lab.join(st["ctx"].get(ev["frm"], BOT))
            st["queue"].append((ev["frm"], ev["to"], lab))
        elif k == "receive":
            hit = next((m for m in st["queue"] if m[0] == ev["frm"] and m[1] == ev["to"]), None)
            if hit is None:
                raise InputError(f"no message {ev['frm']} -> {ev['to']}")
            st["queue"].remove(hit)
            lab = hit[2].join(SL(senders=frozenset([ev["frm"]])))
            st["plan"] = lab
            self._see(st, ev["to"], lab)
        # asAgent, requestAuth, audit, approve, task, deviate: no effect here

    def _execute(self, ev: Event, st, reasons) -> None:
        cid = ev["cid"]
        if cid not in st["calls"]:
            raise InputError(f"execute of unbound call {cid}")
        st["executed"].add(cid)
        c, ctl, pay = st["calls"][cid]
        g, e, o, d = ev.agent, c["effect"], c["obj"], c["dest"]
        internal, endorsed = st["internal"], cid in st["endorsed"]
        for p in pay.confs | (ctl.confs if self.mode == "ctx" else frozenset()):
            if not pol.releasable(p, d, st["rels"], internal):
                reasons.append(("conf", cid))
                break
        if (pol.is_external(e) or pol.is_high(e)) and ctl.untrusted and not endorsed:
            reasons.append(("integrity", cid))
        g_ok = pol.any_perm(st["perms"], g, e, o, d, internal)
        if not g_ok:
            reasons.append(("perm", cid))
        if g_ok and not endorsed:
            for r in sorted(ctl.senders):
                if r not in (g, "uUser") and not pol.any_perm(st["perms"], r, e, o, d, internal):
                    reasons.append(("requester", cid))
                    break
            for r in sorted(ctl.senders):
                if pol.has_dlg(st["dlgs"], r, g) and not pol.dlg_covers(
                        st["dlgs"], r, g, e, o, d, internal):
                    reasons.append(("delegation", cid))
                    break
