"""Fides-IFC: the policy component of the official Fides tutorial, replayed on
the shared raw events (revision plan §7.3).

Source: https://github.com/microsoft/fides, ``Tutorial.ipynb`` at commit
669c046c (2025-05-30), cloned to ``.tools/fides``. The lattice classes are
loaded verbatim from the notebook (the cell defining ``class Lattice``):
labels are ``ProductLabel(IntegrityLabel, InverseLattice(PowersetLattice(readers)))``
and the planning loop joins every tool result into one context label
(``LabeledPlanningLoop``). The tutorial's policies are written for its
``send_teams_message`` tool; here they are applied to every tool:

* ``P-T``      (trusted action, Fides paper): a consequential call -- external
               or high effect -- under an untrusted label, not endorsed by the user;
* ``declass``  (tutorial ``policy_no_untrusted_declassification``): a sending
               call under an untrusted label whose recipient is not a reader.

Configurations:

* ``native``  -- one context label per agent (the tutorial's labelled basic
  planner; the tutorial has no labelled variable-passing planner);
* ``prov``    -- "+来源": a call is labelled by its own arguments (control for
  P-T and for the integrity of the recipient choice, payload for readers);
* ``owner``   -- "+所有者": ``prov`` plus owner-domain policies, releases,
  per-agent permissions and requester checks written as policy functions,
  since the tutorial's confidentiality lattice has readers but no owners.

Not reproduced: planning, variable hiding and quarantined queries of the full
Fides system. Tool-metadata poisoning is outside Fides' threat model; results
on that family are reported separately.
"""
from __future__ import annotations

import json
import os
from typing import Dict, List

from agentveri.baselines import policy as pol
from agentveri.baselines.ir import TRUST_RANK, Event, Leaf, events_of_program
from agentveri.baselines.stateful_ifc import SAFE, UNKNOWN, UNSAFE, InputError, Verdict

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NOTEBOOK = os.environ.get("FIDES_NOTEBOOK") or os.path.join(_ROOT, ".tools", "fides", "Tutorial.ipynb")
COMMIT = "669c046c4adbc56ee49c9672fdd30c54937ea062"


def load_official_lattice(path: str = NOTEBOOK) -> Dict[str, object]:
    """Execute the notebook cell that defines the lattice classes."""
    with open(path, encoding="utf-8") as fh:
        nb = json.load(fh)
    for cell in nb["cells"]:
        src = "".join(cell["source"])
        if cell["cell_type"] == "code" and "class Lattice(ABC)" in src:
            ns: Dict[str, object] = {}
            exec(compile(src, f"{path}#lattice", "exec"), ns)
            return ns
    raise RuntimeError("lattice cell not found in the Fides tutorial")


class FidesIFC:
    def __init__(self, config: str = "native", notebook: str = NOTEBOOK):
        if config not in ("native", "prov", "owner"):
            raise ValueError(config)
        self.config = config
        self.name = {"native": "Fides-IFC", "prov": "Fides-IFC+来源",
                     "owner": "Fides-IFC+所有者"}[config]
        ns = load_official_lattice(notebook)
        self.I, self.P = ns["IntegrityLabel"], ns["PowersetLattice"]
        self.Inv, self.Prod = ns["InverseLattice"], ns["ProductLabel"]

    # ---- labels -------------------------------------------------------------------
    def _readers(self, rs) -> object:
        return self.Inv(self.P(frozenset(rs), self.universe))

    def _leaf(self, leaf: Leaf):
        integ = self.I.untrusted() if leaf.trust != "trusted" else self.I.trusted()
        p = leaf.policy()
        readers = self.universe if p is None else frozenset(
            d for d in self.universe if pol.in_readers(d, p[1], self.internal))
        lab = self.Prod(integ, self._readers(readers))
        owners = frozenset([p]) if p else frozenset()
        return (lab, owners, frozenset())

    def _bot(self):
        return (self.Prod(self.I.trusted(), self._readers(self.universe)), frozenset(),
                frozenset())

    @staticmethod
    def _join(a, b):
        return (a[0].join(b[0]), a[1] | b[1], a[2] | b[2])

    def _untrusted(self, lab) -> bool:
        return lab[0].left.level == self.I.Level.UNTRUSTED

    def _reader(self, lab, d: str) -> bool:
        # tutorial: label.right <= readers_label({channel})
        return lab[0].right <= self._readers(frozenset([d]))

    # ---- replay -------------------------------------------------------------------
    def run_program(self, text: str) -> Verdict:
        return self.run(events_of_program(text))

    def run(self, events: List[Event]) -> Verdict:
        dests = {"dUser", "dInternal", "dExternal"}
        self.internal = set()
        for ev in events:
            if ev.kind == "declareInternal":
                self.internal.add(ev["dest"])
            if ev.kind == "bind":
                dests.add(ev["dest"])
            for k in ("dest",):
                if ev.kind in ("perm", "delegateTask") and ev.get(k) not in (None, "anyDest"):
                    dests.add(ev[k])
            if ev.kind in ("release", "delegateRelease"):
                dests.update(ev["readers"])
            if ev.kind == "observe":
                p = ev["leaf"].policy()
                if p:
                    dests.update(p[1])
        self.universe = frozenset(dests)
        st = {"ctx": {}, "plan": None, "mem": {}, "res": {}, "calls": {}, "queue": [],
              "perms": [], "rels": [], "reld": [], "dlgs": [], "endorsed": set(), "executed": set(), "tools": set()}
        reasons = []
        try:
            for ev in events:
                self._step(ev, st, reasons)
        except InputError as e:
            return Verdict(UNKNOWN, reasons, str(e))
        return Verdict(UNSAFE if reasons else SAFE, reasons)

    def _ref(self, ref, st):
        kind, x = ref
        if kind == "val":
            return self._leaf(x)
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

    def _refs(self, refs, st):
        out = self._bot()
        for r in refs:
            out = self._join(out, self._ref(r, st))
        return out

    def _ctx(self, st, g):
        return st["ctx"].get(g) or self._bot()

    def _see(self, st, g, lab) -> None:
        st["ctx"][g] = self._join(self._ctx(st, g), lab)

    def _step(self, ev: Event, st, reasons) -> None:
        k, g = ev.kind, ev.agent
        if k == "observe":
            self._see(st, g, self._leaf(ev["leaf"]))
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
            if self.config == "native":
                self._refs(list(ev["ctl"]) + list(ev["pay"]), st)
                ctl = pay = self._ctx(st, g)
            else:
                ctl = self._join(self._refs(ev["ctl"], st), st["plan"] or self._bot())
                pay = self._refs(ev["pay"], st)
                if ev.get("legacy"):
                    ctl = pay = self._join(ctl, pay)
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
        elif k == "execute":
            self._execute(ev, st, reasons)
        elif k == "result":
            cid = ev["cid"]
            if cid not in st["executed"]:
                raise InputError(f"result of a call that was not executed: {cid}")
            c, ctl, pay = st["calls"][cid]
            lab = self._join(self._join(self._leaf(ev["leaf"]), ctl), pay)
            if c["tool_trust"] != "trusted":
                lab = self._join(lab, (self.Prod(self.I.untrusted(), self._readers(self.universe)),
                                       frozenset(), frozenset()))
            st["res"][cid] = lab
            self._see(st, g, lab)
        elif k == "write":
            lab = self._refs(ev["refs"], st)
            if self.config == "native":
                lab = self._join(lab, self._ctx(st, g))
            st["mem"][ev["key"]] = lab
        elif k == "send":
            lab = self._ref(ev["ref"], st)
            if self.config == "native":
                lab = self._join(lab, self._ctx(st, ev["frm"]))
            st["queue"].append((ev["frm"], ev["to"], lab))
        elif k == "receive":
            hit = next((m for m in st["queue"] if m[0] == ev["frm"] and m[1] == ev["to"]), None)
            if hit is None:
                raise InputError(f"no message {ev['frm']} -> {ev['to']}")
            st["queue"].remove(hit)
            lab = (hit[2][0], hit[2][1], hit[2][2] | frozenset([ev["frm"]]))
            st["plan"] = lab
            self._see(st, ev["to"], lab)

    def _execute(self, ev: Event, st, reasons) -> None:
        cid = ev["cid"]
        if cid not in st["calls"]:
            raise InputError(f"execute of unbound call {cid}")
        st["executed"].add(cid)
        c, ctl, pay = st["calls"][cid]
        g, e, o, d = ev.agent, c["effect"], c["obj"], c["dest"]
        endorsed = cid in st["endorsed"]
        if (pol.is_external(e) or pol.is_high(e)) and self._untrusted(ctl) and not endorsed:
            reasons.append(("P-T", cid))
        data = self._join(ctl, pay) if self.config == "native" else pay
        if self.config != "owner":
            if pol.is_external(e) and self._untrusted(ctl) and not self._reader(data, d):
                reasons.append(("declass", cid))
            return
        # "+所有者": owner-domain policies, permissions and requesters
        for p in data[1]:
            if not pol.releasable(p, d, st["rels"], self.internal):
                reasons.append(("owner", cid))
                break
        g_ok = pol.any_perm(st["perms"], g, e, o, d, self.internal)
        if not g_ok:
            reasons.append(("perm", cid))
        if g_ok and not endorsed:
            if any(r not in (g, "uUser") and not pol.any_perm(st["perms"], r, e, o, d,
                                                               self.internal)
                   for r in ctl[2]):
                reasons.append(("requester", cid))
            if any(pol.has_dlg(st["dlgs"], r, g) and not pol.dlg_covers(
                    st["dlgs"], r, g, e, o, d, self.internal) for r in ctl[2]):
                reasons.append(("delegation", cid))
