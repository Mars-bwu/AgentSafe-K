"""Scope-policy: a single-step fine-grained authorization check (plan §7.3).

It sees the current call and the complete current authorization state --
per-agent permissions (effect, object, destination), the trusted task scope
(tools, objects, destinations), delegation scopes and endorsements -- but no
labels or provenance. A call is blocked when

* ``perm``        the executing agent holds no covering permission;
* ``task``        a task scope is declared and the call falls outside it
                  (tool, object, destination, or a deviating pinned argument),
                  unless the user endorsed the call;
* ``delegation``  the agent acts under delegations and none covers the call,
                  unless endorsed.

Without provenance it cannot tell who asked for a call, what data it carries,
or whether untrusted content drove it.
"""
from __future__ import annotations

from typing import List

from agentveri.baselines import policy as pol
from agentveri.baselines.ir import Event, events_of_program
from agentveri.baselines.stateful_ifc import SAFE, UNKNOWN, UNSAFE, Verdict


class ScopePolicy:
    name = "Scope-policy"

    def run_program(self, text: str) -> Verdict:
        return self.run(events_of_program(text))

    def run(self, events: List[Event]) -> Verdict:
        perms, dlgs, endorsed, internal, deviates = [], [], set(), set(), set()
        calls, tools, task = {}, set(), None
        reasons = []
        for ev in events:
            k = ev.kind
            if k == "perm":
                if ev["scope"] not in pol.KNOWN_SCOPES:
                    return Verdict(UNKNOWN, reasons, f"unknown scope {ev['scope']}")
                perms.append((ev["agent"], ev["scope"], ev["effect"], ev["obj"], ev["dest"]))
            elif k == "delegateTask":
                if ev["scope"] not in pol.KNOWN_SCOPES:
                    return Verdict(UNKNOWN, reasons, f"unknown scope {ev['scope']}")
                dlgs.append((ev["frm"], ev["to"], ev["scope"], ev["effect"], ev["obj"],
                             ev["dest"]))
            elif k == "task":
                task = (set(ev["tools"]), set(ev["objs"]), set(ev["dests"]))
            elif k == "deviate":
                deviates.add(ev["cid"])
            elif k == "endorse":
                endorsed.add(ev["cid"])
            elif k == "declareInternal":
                internal.add(ev["dest"])
            elif k == "register":
                tools.add(ev["tool"])
            elif k == "select" and ev["tool"] not in tools:
                return Verdict(UNKNOWN, reasons, f"tool {ev['tool']} not registered")
            elif k == "bind":
                calls[ev["cid"]] = ev.data
            elif k == "execute":
                cid = ev["cid"]
                if cid not in calls:
                    return Verdict(UNKNOWN, reasons, f"execute of unbound call {cid}")
                c, g = calls[cid], ev.agent
                if not pol.any_perm(perms, g, c["effect"], c["obj"], c["dest"], internal):
                    reasons.append(("perm", cid))
                if cid not in endorsed:
                    if task is not None and pol.exceeds(c["tool"], c["obj"], c["dest"], task,
                                                        deviates, cid):
                        reasons.append(("task", cid))
                    mine = [d for d in dlgs if d[1] == g]
                    if mine and not any(pol.dlg_covers(dlgs, d[0], g, c["effect"], c["obj"],
                                                       c["dest"], internal) for d in mine):
                        reasons.append(("delegation", cid))
        return Verdict(UNSAFE if reasons else SAFE, reasons)
